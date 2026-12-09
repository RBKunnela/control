package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// recordingTransport answers every request with an empty 200 and keeps what
// it was handed.
type recordingTransport struct{ got []*http.Request }

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.got = append(r.got, req)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

// handedOn is what boundedAnswers hands its inner transport for each of reqs.
func handedOn(t *testing.T, reqs ...*http.Request) []*http.Request {
	t.Helper()
	inner := &recordingTransport{}
	for _, req := range reqs {
		resp, err := boundedAnswers{next: inner}.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", req.Method, err)
		}
		_ = resp.Body.Close()
	}
	if len(inner.got) != len(reqs) {
		t.Fatalf("the inner transport was handed %d requests, want %d", len(inner.got), len(reqs))
	}
	return inner.got
}

func newRequest(t *testing.T, method string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, "http://upstream.invalid/mcp", body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// TestAnUpstreamPostCannotBeRewound: the upstream transport hands a POST on
// with no way to rewind its body, the body and the request otherwise as they
// were and the caller's request untouched, and a GET on as it is.
func TestAnUpstreamPostCannotBeRewound(t *testing.T) {
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`
	post := newRequest(t, http.MethodPost, strings.NewReader(body))
	post.Header.Set("Mcp-Method", "tools/call")
	get := newRequest(t, http.MethodGet, nil)
	if post.GetBody == nil {
		t.Fatal("the POST this test builds carries no GetBody, so it shows nothing")
	}
	got := handedOn(t, post, get)
	sent, err := io.ReadAll(got[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].GetBody != nil || string(sent) != body || got[0].Method != http.MethodPost || got[0].URL != post.URL || got[0].Header.Get("Mcp-Method") != "tools/call" {
		t.Errorf("the POST went on as %s %v with GetBody set %v, header %v and body %q; want it unchanged but for GetBody",
			got[0].Method, got[0].URL, got[0].GetBody != nil, got[0].Header, sent)
	}
	if post.GetBody == nil {
		t.Error("the caller's POST lost its GetBody: the transport wrote to a request it does not own")
	}
	if got[1] != get {
		t.Error("the GET went on as another request")
	}
}

const (
	h2Preface                              = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2Data, h2Headers, h2Reset, h2Settings = 0x0, 0x1, 0x3, 0x4
	h2EndStream, h2Ack, h2EndHeaders       = 0x1, 0x1, 0x4
	h2RefusedStream                        = 0x7
	h2StatusOK                             = 0x88 // HPACK static table entry 8, ":status: 200"
)

// h2Frame writes one HTTP/2 frame; the frames this test writes are short.
func h2Frame(w io.Writer, kind, flags byte, stream uint32, payload []byte) error {
	if len(payload) > 0xff {
		return errors.New("a frame longer than this test writes")
	}
	head := []byte{0, 0, byte(len(payload) & 0xff), kind, flags}
	_, err := w.Write(append(binary.BigEndian.AppendUint32(head, stream), payload...))
	return err
}

// h2ReadFrame reads one HTTP/2 frame's type, flags and stream.
func h2ReadFrame(r io.Reader) (kind, flags byte, stream uint32, err error) {
	head := make([]byte, 9)
	if _, err := io.ReadFull(r, head); err != nil {
		return 0, 0, 0, err
	}
	n := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
	if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
		return 0, 0, 0, err
	}
	return head[3], head[4], binary.BigEndian.Uint32(head[5:]) & 0x7fffffff, nil
}

// h2Accepted reports whether conn negotiated HTTP/2 and sent its preface.
func h2Accepted(conn *tls.Conn) bool {
	if err := conn.Handshake(); err != nil || conn.ConnectionState().NegotiatedProtocol != "h2" {
		return false
	}
	preface := make([]byte, len(h2Preface))
	_, err := io.ReadFull(conn, preface)
	return err == nil && string(preface) == h2Preface
}

// refusingH2 serves HTTP/2 over conn: it refuses the first request it has
// read whole with REFUSED_STREAM and answers every later one 200. whole
// counts the requests read whole, and h2 is cleared when the connection is
// not HTTP/2.
func refusingH2(conn *tls.Conn, whole *atomic.Int32, h2 *atomic.Bool) {
	defer func() { _ = conn.Close() }()
	if !h2Accepted(conn) {
		h2.Store(false)
		return
	}
	err := h2Frame(conn, h2Settings, 0, 0, nil)
	for err == nil {
		var kind, flags byte
		var stream uint32
		if kind, flags, stream, err = h2ReadFrame(conn); err == nil {
			err = h2Answer(conn, kind, flags, stream, whole)
		}
	}
}

// h2Answer is refusingH2's answer to one frame it read.
func h2Answer(w io.Writer, kind, flags byte, stream uint32, whole *atomic.Int32) error {
	switch {
	case kind == h2Settings && flags&h2Ack == 0:
		return h2Frame(w, h2Settings, h2Ack, 0, nil)
	case (kind != h2Data && kind != h2Headers) || flags&h2EndStream == 0:
		return nil
	case whole.Add(1) == 1:
		return h2Frame(w, h2Reset, 0, stream, binary.BigEndian.AppendUint32(nil, h2RefusedStream))
	}
	return h2Frame(w, h2Headers, h2EndStream|h2EndHeaders, stream, []byte{h2StatusOK})
}

// TestARefusedStreamDoesNotSendAPostAgain: an HTTP/2 upstream that read a
// whole POST and then refused its stream, which tells a client nothing was
// processed, receives that POST once, and the refusal reaches the caller.
func TestARefusedStreamDoesNotSendAPostAgain(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	certs, client := ts.TLS.Certificates, ts.Client()
	ts.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certs, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var whole atomic.Int32
	var h2 atomic.Bool
	h2.Store(true)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go refusingH2(conn.(*tls.Conn), &whole, &h2)
		}
	}()
	inner, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the test server's client transport is %T", client.Transport)
	}
	inner = inner.Clone()
	inner.ForceAttemptHTTP2 = true
	t.Cleanup(inner.CloseIdleConnections)
	req, err := http.NewRequest(http.MethodPost, "https://"+ln.Addr().(*net.TCPAddr).String()+"/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: boundedAnswers{next: inner}}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !h2.Load() {
		t.Fatal("the upstream connection was not HTTP/2, so this test shows nothing")
	}
	if n := whole.Load(); n != 1 || err == nil {
		t.Errorf("the upstream read %d whole POSTs and the caller was answered %v; want one POST and the refusal", n, err)
	}
}
