package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/guardana/control/internal/files"
)

const (
	// maxAttempts bounds the posts of one notice within a run.
	maxAttempts = 3
	// maxResponseBytes is as much of an answer's body as is read; it is
	// discarded unread.
	maxResponseBytes = 4 << 10
	// MaxCredentialBytes bounds a credential file.
	MaxCredentialBytes = 4 << 10
	// MinHMACKeyBytes is the shortest signing secret taken.
	MinHMACKeyBytes = 32
)

// retryBackoff is the fixed pause before a post is tried again; a test
// shortens it.
var retryBackoff = 500 * time.Millisecond

// webhookRoots are the certificate authorities a webhook's certificate is
// held to; nil is the system's, and a test sets its own.
var webhookRoots *x509.CertPool

// lookupHost resolves a webhook's host name; a test answers for it.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Webhook is where notices are posted and what a post carries. URL is https,
// or http to a loopback address only. Authorization, when set, is the
// Authorization header's value; HMACKey, when set, signs each post.
type Webhook struct {
	URL           string
	Authorization string
	HMACKey       []byte
}

// target is the webhook's URL, refused with ErrOptions unless it is http or
// https with a host and no user, password or fragment, and refused too when
// the Authorization value could not travel as one header line or the
// signing secret is short. No refusal quotes the URL, which may hold a
// secret of its own, or the Authorization value.
func (w Webhook) target() (*url.URL, error) {
	u, err := url.Parse(w.URL)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: the webhook URL does not parse", ErrOptions)
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, fmt.Errorf("%w: the webhook URL is neither https nor http", ErrOptions)
	case u.Host == "" || u.Opaque != "":
		return nil, fmt.Errorf("%w: the webhook URL names no host", ErrOptions)
	case u.User != nil:
		return nil, fmt.Errorf("%w: the webhook URL carries a user; the credential goes in the Authorization file", ErrOptions)
	case u.Fragment != "" || strings.Contains(w.URL, "#"):
		return nil, fmt.Errorf("%w: the webhook URL carries a fragment", ErrOptions)
	}
	if err := w.checkCredentials(); err != nil {
		return nil, err
	}
	return u, nil
}

func (w Webhook) checkCredentials() error {
	switch {
	case w.Authorization != "" && !headerValue(w.Authorization):
		return fmt.Errorf("%w: the Authorization value is not one line of printable text", ErrOptions)
	case w.HMACKey != nil && len(w.HMACKey) < MinHMACKeyBytes:
		return fmt.Errorf("%w: the signing secret is %d bytes, at least %d", ErrOptions, len(w.HMACKey), MinHMACKeyBytes)
	}
	return nil
}

func headerValue(v string) bool {
	for _, c := range []byte(v) {
		if c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return strings.TrimSpace(v) == v
}

// ReadCredential reads a credential file: a regular file of this account,
// not a link, that the group and others cannot reach, of at most
// MaxCredentialBytes. One line ending is taken off its end; what is left
// must not be empty. A refusal names the path and never the content.
func ReadCredential(path string) ([]byte, error) {
	judged, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredential, err)
	}
	if judged.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s is a link", ErrCredential, path)
	}
	raw, err := files.ReadOwnedOf(path, MaxCredentialBytes, 0o077, os.Geteuid(), judged)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCredential, path, credentialCause(err))
	}
	raw = bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", ErrCredential, path)
	}
	return raw, nil
}

// credentialCause is err without a path in it.
func credentialCause(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// poster posts notices to one webhook, each through a fresh connection whose
// address was judged as it was dialled.
type poster struct {
	w      Webhook
	u      *url.URL
	client *http.Client
	now    func() time.Time
}

func newPoster(w Webhook, timeout time.Duration, now func() time.Time) (*poster, error) {
	u, err := w.target()
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialJudged(u.Scheme == "http"),
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: webhookRoots},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
	}
	return &poster{w: w, u: u, client: client, now: now}, nil
}

// dialJudged resolves the address itself and dials only an address it has
// judged, so the name is never what is judged. Over plain http every
// address the name resolves to must be loopback, and the dialer's Control
// holds the address actually dialled to the same rule.
func dialJudged(plain bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		addrs, err := resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if plain && !a.Unmap().IsLoopback() {
				return nil, fmt.Errorf("%w: %s resolves to %s", ErrNotLoopback, host, a)
			}
		}
		d := net.Dialer{Control: func(_, dialled string, _ syscall.RawConn) error {
			return judgeDialled(plain, dialled)
		}}
		var errs []error
		for _, a := range addrs {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	addrs, err := lookupHost(ctx, host)
	if err == nil && len(addrs) == 0 {
		err = fmt.Errorf("%s resolves to no address", host)
	}
	return addrs, err
}

func judgeDialled(plain bool, dialled string) error {
	if !plain {
		return nil
	}
	host, _, err := net.SplitHostPort(dialled)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Unmap().IsLoopback() {
		return fmt.Errorf("%w: %s", ErrNotLoopback, dialled)
	}
	return nil
}

// post sends body, trying again after retryBackoff, up to maxAttempts in
// all, only when no connection was made or the answer was 5xx; a refused
// address, a redirect and a certificate that does not verify are final.
// Only a 2xx answer delivers it.
func (p *poster) post(ctx context.Context, body []byte) error {
	var err error
	for attempt := 1; ; attempt++ {
		var again bool
		if again, err = p.once(ctx, body); err == nil {
			return nil
		}
		if !again || attempt == maxAttempts || ctx.Err() != nil {
			return fmt.Errorf("attempt %d of %d: %w", attempt, maxAttempts, err)
		}
		t := time.NewTimer(retryBackoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// retryable reports whether a post that made no answer may be tried again:
// not after a refused address, a redirect, a certificate that does not
// verify, or ctx done.
func retryable(ctx context.Context, err error) bool {
	return !errors.Is(err, ErrRedirect) && !errors.Is(err, ErrNotLoopback) && !unverified(err) && ctx.Err() == nil
}

// unverified reports a certificate the handshake did not verify, which no
// later attempt within a run would verify either.
func unverified(err error) bool {
	var verify *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verify) || errors.As(err, &authority) || errors.As(err, &host) || errors.As(err, &invalid)
}

// once posts body one time and reports whether a failure may be tried
// again. The answer's body is read up to maxResponseBytes and discarded:
// only its status counts.
func (p *poster) once(ctx context.Context, body []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.u.String(), bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("posting the notice: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if p.w.Authorization != "" {
		req.Header.Set("Authorization", p.w.Authorization)
	}
	if p.w.HMACKey != nil {
		ts := p.now().Unix()
		req.Header.Set("X-Notice-Timestamp", fmt.Sprint(ts))
		req.Header.Set("X-Notice-Signature", Signature(p.w.HMACKey, ts, body))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return retryable(ctx, err), fmt.Errorf("posting the notice: %w", err)
	}
	_, rerr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	err = errors.Join(rerr, resp.Body.Close())
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return false, nil
	case resp.StatusCode >= 500 && resp.StatusCode <= 599:
		return true, fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode)
	}
	return false, errors.Join(fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode), err)
}
