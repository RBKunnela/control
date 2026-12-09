package mcp

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// errSecondSend refuses a call, a read or a prompt the library would send
// for an admitted call already sent, or with no admitted call behind it.
const errSecondSend Error = "a second send for one admitted call"

// sendState is one admitted call's send, carried on the context it is sent
// under, so that whatever path in the library sends, one send leaves.
type sendState struct {
	sent atomic.Bool
	// upstream is the result as the upstream gave it, when the library was
	// handed a copy with its cache lifetime cleared.
	upstream mcp.Result
}

type sendKey struct{}

func withSend(ctx context.Context) (context.Context, *sendState) {
	st := &sendState{}
	return context.WithValue(ctx, sendKey{}, st), st
}

// answer is what the send came to as the upstream gave it: the result
// before its cache lifetime was cleared, and a refusal the library was kept
// from reading as the wire error it is.
func (st *sendState) answer(res mcp.Result, err error) (mcp.Result, error) {
	var refused *headerRefusal
	if errors.As(err, &refused) {
		return nil, refused.wire
	}
	if err == nil && st.upstream != nil {
		return st.upstream, nil
	}
	return res, err
}

// headerRefusal is an upstream's -32020 answer to a tools/call, in a form the
// library does not read as one: it would list the tools again and send the
// call a second time under a definition the manifest never scanned.
type headerRefusal struct{ wire *jsonrpc.Error }

func (e *headerRefusal) Error() string { return e.wire.Error() }

// upstreamSending is the sending middleware of the client toward every
// upstream. A call, a read or a prompt leaves once for its admitted call,
// and no answer the library keeps can serve a later request in place of the
// upstream.
func upstreamSending(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case methodCallTool, methodReadResource, methodGetPrompt:
			return sendAdmitted(ctx, next, method, req)
		}
		res, err := next(ctx, method, req)
		return uncached(res), err
	}
}

func sendAdmitted(ctx context.Context, next mcp.MethodHandler, method string, req mcp.Request) (mcp.Result, error) {
	st, _ := ctx.Value(sendKey{}).(*sendState)
	if st == nil || st.sent.Swap(true) {
		return nil, errSecondSend
	}
	res, err := next(ctx, method, req)
	var werr *jsonrpc.Error
	if method == methodCallTool && errors.As(err, &werr) && werr.Code == mcp.CodeHeaderMismatch {
		return nil, &headerRefusal{wire: &jsonrpc.Error{Code: werr.Code, Message: werr.Message, Data: werr.Data}}
	}
	if out := uncached(res); err == nil && out != res {
		st.upstream = res
		return out, nil
	}
	return res, err
}

// uncached is res with its cache lifetime cleared, so the library keeps
// nothing of it it would serve: an admitted read and an agent's forwarded
// list reach the upstream every time.
func uncached(res mcp.Result) mcp.Result {
	switch r := res.(type) {
	case *mcp.ReadResourceResult:
		return withoutTTL(r, func(c *mcp.ReadResourceResult) *int { return &c.TTLMs })
	case *mcp.ListResourcesResult:
		return withoutTTL(r, func(c *mcp.ListResourcesResult) *int { return &c.TTLMs })
	case *mcp.ListResourceTemplatesResult:
		return withoutTTL(r, func(c *mcp.ListResourceTemplatesResult) *int { return &c.TTLMs })
	case *mcp.ListPromptsResult:
		return withoutTTL(r, func(c *mcp.ListPromptsResult) *int { return &c.TTLMs })
	}
	return res
}

func withoutTTL[T any, P interface {
	*T
	mcp.Result
}](r P, ttl func(P) *int) mcp.Result {
	if r == nil || *ttl(r) <= 0 {
		return r
	}
	c := *r
	out := P(&c)
	*ttl(out) = 0
	return out
}
