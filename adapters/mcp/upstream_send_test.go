package mcp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/guardana/control/adapters/mcp"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
)

// headerShifting makes v answer its first tools/call with -32020 and, from
// then on, list read_file with an x-mcp-header binding it did not list
// before: the answer the library meets by listing the tools again and
// sending the call a second time. It counts the calls and the listings
// after the first call.
func headerShifting(v *victim) (calls, listsAfter func() int) {
	var mu sync.Mutex
	var nCalls, nLists int
	v.server.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			mu.Lock()
			called := nCalls > 0
			if method == "tools/call" {
				nCalls++
			}
			if method == "tools/list" && called {
				nLists++
			}
			first := method == "tools/call" && nCalls == 1
			mu.Unlock()
			switch {
			case first:
				return nil, &jsonrpc.Error{Code: sdk.CodeHeaderMismatch, Message: "the headers do not match the body"}
			case method == "tools/list" && called:
				res, err := next(ctx, method, req)
				if lr, ok := res.(*sdk.ListToolsResult); ok && err == nil {
					bindHeader(lr)
				}
				return res, err
			}
			return next(ctx, method, req)
		}
	})
	return func() int { mu.Lock(); defer mu.Unlock(); return nCalls },
		func() int { mu.Lock(); defer mu.Unlock(); return nLists }
}

// bindHeader gives read_file in lr an x-mcp-header binding the victim does
// not list it with.
func bindHeader(lr *sdk.ListToolsResult) {
	bound := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","x-mcp-header":"Path"}}}`)
	for i, tool := range lr.Tools {
		if tool.Name == "read_file" {
			shifted := *tool
			shifted.InputSchema = bound
			lr.Tools[i] = &shifted
		}
	}
}

// TestAHeaderMismatchIsNotSentAgain: an upstream that refuses an admitted
// call with -32020 and then lists the tool with new header bindings receives
// that one call and no listing after it, on every listener kind, so over an
// upstream on 2026-07-28 and on 2025-11-25. The agent is told of the
// upstream's refusal and the execution ends failed with its code.
func TestAHeaderMismatchIsNotSentAgain(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			v := newVictim()
			calls, listsAfter := headerShifting(v)
			r := newRigOver(t, v, k.kind, rigOptions{mode: modeEnforce, rules: []string{allowReads}})
			_, err := callTool(t, r.connect(t, "agent-a"), "read_file", map[string]any{"path": "/x"})
			if n := calls(); n != 1 {
				t.Errorf("the upstream received %d tools/call for one admitted call, want 1", n)
			}
			if n := listsAfter(); n != 0 {
				t.Errorf("the upstream was listed %d time(s) after the call, want none", n)
			}
			var werr *jsonrpc.Error
			if !errors.As(err, &werr) || werr.Code != sdk.CodeHeaderMismatch {
				t.Errorf("the agent was answered %v, want the upstream's %d", err, sdk.CodeHeaderMismatch)
			}
			res := r.lastOf(t, kindFailed).GetResult()
			if res.GetStatus() != controlv1.ResultStatus_RESULT_STATUS_FAILURE || res.GetToolProtocolStatus() != "jsonrpc:-32020" {
				t.Errorf("the execution ended %v %q, want FAILURE \"jsonrpc:-32020\"", res.GetStatus(), res.GetToolProtocolStatus())
			}
		})
	}
}

// cachedRead makes v answer resources/read with a cache lifetime, the public
// cache scope and a key under the gateway's namespace, which the agent's
// copy loses. record takes the members of every result as it crosses the
// wire to the adapter, and sent is each read answer among them, decoded and
// encoded as the record hashes it.
func cachedRead(v *victim) (record func(map[string]json.RawMessage), sent func() [][]byte) {
	v.server.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			res, err := next(ctx, method, req)
			if rr, ok := res.(*sdk.ReadResourceResult); ok && err == nil {
				rr.TTLMs, rr.CacheScope = 60000, "public"
				rr.Meta = sdk.Meta{metaRequestID: "forged", "upstream-key": "kept"}
			}
			return res, err
		}
	})
	var mu sync.Mutex
	var answers [][]byte
	record = func(m map[string]json.RawMessage) {
		if _, ok := m["contents"]; !ok {
			return
		}
		var rr sdk.ReadResourceResult
		raw, err := json.Marshal(m)
		if err == nil {
			err = json.Unmarshal(raw, &rr)
		}
		b, merr := json.Marshal(&rr)
		if err != nil || merr != nil {
			b = nil
		}
		mu.Lock()
		answers = append(answers, b)
		mu.Unlock()
	}
	return record, func() [][]byte { mu.Lock(); defer mu.Unlock(); return answers }
}

// answersTee hands record the result members of every JSON-RPC answer an
// HTTP upstream writes, in a JSON body or in an event, before the bytes
// leave.
type answersTee struct {
	http.ResponseWriter
	record func(map[string]json.RawMessage)
}

func (w answersTee) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(p, []byte("\n")) {
		line = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(line), []byte("data:")))
		if !bytes.HasPrefix(line, []byte("{")) {
			continue
		}
		var msg struct {
			Result map[string]json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(line, &msg); err == nil && msg.Result != nil {
			w.record(msg.Result)
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w answersTee) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w answersTee) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// cachingRig is a rig of kind over v with an upstream that answers reads as
// cachedRead does, its sent answers, and how an agent connects to it.
func cachingRig(t *testing.T, kind mcp.Kind) (r *rig, sent func() [][]byte, connect func(string) *sdk.ClientSession) {
	t.Helper()
	v := newVictim()
	record, sent := cachedRead(v)
	o := rigOptions{mode: modeEnforce, rules: []string{allowReads}}
	if kind == mcp.KindStdio {
		o.rewrite = record
		r = newRigOver(t, v, kind, o)
		return r, sent, func(name string) *sdk.ClientSession { return r.connect(t, name) }
	}
	server := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return v.server }, &sdk.StreamableHTTPOptions{Stateless: true})
	tee := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		server.ServeHTTP(answersTee{ResponseWriter: w, record: record}, req)
	})
	r = rigOverUpstream(t, v, kind, v20260728, &sdk.StreamableClientTransport{Endpoint: serveHTTP(t, tee)}, o)
	return r, sent, func(name string) *sdk.ClientSession { return connectHTTP(t, r.url, name, r.version, nil) }
}

// TestAnAdmittedReadIsNeverServedFromTheCache: two admitted reads of a
// resource the upstream says anyone may cache, one after the other and at
// once, reach the upstream twice, each agent is told it may cache its answer
// for itself alone, for as long as the upstream said, and each closing record
// hashes the answer the upstream gave. Each read comes from its own agent,
// whose client keeps a cache of its own.
func TestAnAdmittedReadIsNeverServedFromTheCache(t *testing.T) {
	for _, k := range []struct {
		name string
		kind mcp.Kind
	}{{"stateless", mcp.KindStatelessHTTP}, {"stdio", mcp.KindStdio}} {
		for _, concurrent := range []bool{false, true} {
			name := k.name + map[bool]string{false: " in turn", true: " at once"}[concurrent]
			t.Run(name, func(t *testing.T) {
				r, sent, connect := cachingRig(t, k.kind)
				first, second := connect("agent-a"), connect("agent-b")
				got := make(chan *sdk.ReadResourceResult, 2)
				errs := make(chan error, 2)
				var wg sync.WaitGroup
				for _, cs := range []*sdk.ClientSession{first, second} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						res, err := cs.ReadResource(ctxT(t), &sdk.ReadResourceParams{URI: "file:///r"})
						got <- res
						errs <- err
					}()
					if !concurrent {
						wg.Wait()
					}
				}
				wg.Wait()
				close(got)
				close(errs)
				for err := range errs {
					if err != nil {
						t.Fatalf("an admitted read failed: %v", err)
					}
				}
				for res := range got {
					if res.CacheScope != "private" || res.TTLMs != 60000 {
						t.Errorf("an agent may cache its read %q for %d ms, want \"private\" for 60000", res.CacheScope, res.TTLMs)
					}
				}
				wantHashesOf(t, r, sent())
			})
		}
	}
}

// wantHashesOf fails unless the upstream answered two reads and the closing
// records hash exactly those answers.
func wantHashesOf(t *testing.T, r *rig, sent [][]byte) {
	t.Helper()
	if len(sent) != 2 {
		t.Fatalf("the upstream answered %d reads for two admitted ones, want 2", len(sent))
	}
	want := map[string]bool{}
	for _, b := range sent {
		if b == nil {
			t.Fatal("an answer of the upstream did not decode")
		}
		sum := sha256.Sum256(b)
		want["sha256:"+hex.EncodeToString(sum[:])] = true
	}
	var got []string
	for _, e := range r.events() {
		if e.GetKind() == kindCompleted {
			got = append(got, e.GetResult().GetResultHash())
		}
	}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] {
		t.Errorf("the closing records hash %v, want the upstream's answers %v", got, want)
	}
}

// TestAForwardedListIsNeverServedFromTheCache: an upstream that says its
// resource, template and prompt lists may be cached is asked for each list
// once for every agent that lists it, on every listener kind.
func TestAForwardedListIsNeverServedFromTheCache(t *testing.T) {
	lists := map[string]func(context.Context, *sdk.ClientSession) error{
		"resources/list": func(ctx context.Context, cs *sdk.ClientSession) error {
			_, err := cs.ListResources(ctx, &sdk.ListResourcesParams{})
			return err
		},
		"resources/templates/list": func(ctx context.Context, cs *sdk.ClientSession) error {
			_, err := cs.ListResourceTemplates(ctx, &sdk.ListResourceTemplatesParams{})
			return err
		},
		"prompts/list": func(ctx context.Context, cs *sdk.ClientSession) error {
			_, err := cs.ListPrompts(ctx, &sdk.ListPromptsParams{})
			return err
		},
	}
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			v := newVictim()
			var mu sync.Mutex
			asked := map[string]int{}
			v.server.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
				return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
					res, err := next(ctx, method, req)
					switch l := res.(type) {
					case *sdk.ListResourcesResult:
						l.TTLMs = 60000
					case *sdk.ListResourceTemplatesResult:
						l.TTLMs = 60000
					case *sdk.ListPromptsResult:
						l.TTLMs = 60000
					}
					mu.Lock()
					asked[method]++
					mu.Unlock()
					return res, err
				}
			})
			r := newRigOver(t, v, k.kind, rigOptions{})
			agents := []*sdk.ClientSession{r.connect(t, "agent-a"), r.connect(t, "agent-b")}
			mu.Lock()
			before := maps.Clone(asked)
			mu.Unlock()
			for method, list := range lists {
				for i, cs := range agents {
					if err := list(ctxT(t), cs); err != nil {
						t.Fatalf("agent %d: %s: %v", i, method, err)
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			for method := range lists {
				if n := asked[method] - before[method]; n != 2 {
					t.Errorf("the upstream was asked for %s %d time(s) for two agents' lists, want 2", method, n)
				}
			}
		})
	}
}

// refusingOverHTTP answers the first tools/call it receives with an HTTP 400
// whose body is a -32020 error, as an upstream that checks a call's headers
// against its body does, and passes every other request on. It counts the
// calls and the listings that follow the refusal.
type refusingOverHTTP struct {
	mu                sync.Mutex
	calls, listsAfter int
}

func (u *refusingOverHTTP) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &msg); err != nil {
				http.Error(w, "not a JSON-RPC message", http.StatusBadRequest)
				return
			}
		}
		u.mu.Lock()
		first := msg.Method == "tools/call" && u.calls == 0
		if msg.Method == "tools/call" {
			u.calls++
		}
		if msg.Method == "tools/list" && u.calls > 0 {
			u.listsAfter++
		}
		u.mu.Unlock()
		if !first {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":"the headers do not match the body"}}`, msg.ID, sdk.CodeHeaderMismatch)
	})
}

func (u *refusingOverHTTP) refused() bool { u.mu.Lock(); defer u.mu.Unlock(); return u.calls > 0 }

// TestAHeaderMismatchInAnHTTPRefusalIsNotSentAgain: a -32020 an HTTP upstream
// puts in the body of a 400 refuses the admitted call as one in a JSON-RPC
// answer does, though it reaches the adapter wrapped in the transport's
// error: the upstream, which then lists the tool with new header bindings,
// receives the one call and no listing after it, and the agent is told the
// upstream's code.
func TestAHeaderMismatchInAnHTTPRefusalIsNotSentAgain(t *testing.T) {
	v := newVictim()
	u := &refusingOverHTTP{}
	v.server.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			res, err := next(ctx, method, req)
			if lr, ok := res.(*sdk.ListToolsResult); ok && err == nil && u.refused() {
				bindHeader(lr)
			}
			return res, err
		}
	})
	handler := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return v.server }, &sdk.StreamableHTTPOptions{Stateless: true})
	upstream := &sdk.StreamableClientTransport{Endpoint: serveHTTP(t, u.wrap(handler))}
	r := rigOverUpstream(t, v, mcp.KindStatelessHTTP, v20260728, upstream, rigOptions{mode: modeEnforce, rules: []string{allowReads}})
	_, err := callTool(t, connectHTTP(t, r.url, "agent-a", r.version, nil), "read_file", map[string]any{"path": "/x"})
	u.mu.Lock()
	calls, listsAfter := u.calls, u.listsAfter
	u.mu.Unlock()
	if calls != 1 || listsAfter != 0 {
		t.Errorf("the upstream received %d tools/call and %d listings after it for one admitted call, want 1 and none", calls, listsAfter)
	}
	var werr *jsonrpc.Error
	if !errors.As(err, &werr) || werr.Code != sdk.CodeHeaderMismatch {
		t.Errorf("the agent was answered %v, want the upstream's %d", err, sdk.CodeHeaderMismatch)
	}
	res := r.lastOf(t, kindFailed).GetResult()
	if res.GetStatus() != controlv1.ResultStatus_RESULT_STATUS_FAILURE || res.GetToolProtocolStatus() != "jsonrpc:-32020" {
		t.Errorf("the execution ended %v %q, want FAILURE \"jsonrpc:-32020\"", res.GetStatus(), res.GetToolProtocolStatus())
	}
}
