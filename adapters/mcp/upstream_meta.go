package mcp

import (
	"reflect"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// upstreamResult is an upstream answer as the agent sees it: without the
// _meta keys under the gateway's namespace, which only the gateway speaks
// for, on the result and on every block and resource it carries, and without
// input requests or a request state, which would have the agent's client
// answer the upstream and send the call again. A read keeps the upstream's
// cache lifetime under the private scope the adapter's lists carry, since it
// was decided for one principal. It runs after the answer was encoded for the
// record, so the hash stays the upstream's, and it strips a copy, since the
// library may hand the answer it decoded to another request.
func upstreamResult(res mcp.Result) mcp.Result {
	switch r := res.(type) {
	case *mcp.CallToolResult:
		if r == nil {
			return res
		}
		c := *r
		c.Meta, c.InputRequests, c.RequestState = stripMeta(c.Meta), nil, ""
		c.Content = strippedContents(c.Content)
		return &c
	case *mcp.ReadResourceResult:
		if r == nil {
			return res
		}
		c := *r
		c.Meta, c.InputRequests, c.RequestState = stripMeta(c.Meta), nil, ""
		c.Contents = strippedResources(r.Contents)
		c.CacheScope = cacheScopePrivate
		return &c
	case *mcp.GetPromptResult:
		if r == nil {
			return res
		}
		c := *r
		c.Meta, c.InputRequests, c.RequestState = stripMeta(c.Meta), nil, ""
		c.Messages = strippedMessages(r.Messages)
		return &c
	}
	return res
}

func strippedMessages(messages []*mcp.PromptMessage) []*mcp.PromptMessage {
	if messages == nil {
		return nil
	}
	out := make([]*mcp.PromptMessage, len(messages))
	for i, m := range messages {
		if m != nil {
			c := *m
			c.Content = strippedContent(m.Content)
			m = &c
		}
		out[i] = m
	}
	return out
}

func strippedContents(blocks []mcp.Content) []mcp.Content {
	if blocks == nil {
		return nil
	}
	out := make([]mcp.Content, len(blocks))
	for i, b := range blocks {
		out[i] = strippedContent(b)
	}
	return out
}

// strippedContent is a copy of a block with its _meta stripped and that of
// what it nests: an embedded resource's contents, a tool result's blocks. A
// block that is a nil pointer behind the interface is passed on as it is.
func strippedContent(c mcp.Content) mcp.Content {
	if c == nil || reflect.ValueOf(c).IsNil() {
		return c
	}
	switch b := c.(type) {
	case *mcp.TextContent:
		return stripped1(b, func(d *mcp.TextContent) *mcp.Meta { return &d.Meta })
	case *mcp.ImageContent:
		return stripped1(b, func(d *mcp.ImageContent) *mcp.Meta { return &d.Meta })
	case *mcp.AudioContent:
		return stripped1(b, func(d *mcp.AudioContent) *mcp.Meta { return &d.Meta })
	case *mcp.ResourceLink:
		return stripped1(b, func(d *mcp.ResourceLink) *mcp.Meta { return &d.Meta })
	case *mcp.ToolUseContent: //nolint:staticcheck // deprecated for sampling, yet the SDK decodes it in any result an upstream sends
		return stripped1(b, func(d *mcp.ToolUseContent) *mcp.Meta { return &d.Meta }) //nolint:staticcheck // as above
	case *mcp.EmbeddedResource:
		d := stripped1(b, func(d *mcp.EmbeddedResource) *mcp.Meta { return &d.Meta })
		d.Resource = strippedResource(d.Resource)
		return d
	case *mcp.ToolResultContent: //nolint:staticcheck // deprecated for sampling, yet the SDK decodes it in any result an upstream sends
		d := stripped1(b, func(d *mcp.ToolResultContent) *mcp.Meta { return &d.Meta }) //nolint:staticcheck // as above
		d.Content = strippedContents(d.Content)
		return d
	}
	return c
}

// stripped1 is a copy of one item with its _meta stripped.
func stripped1[T any](it *T, meta func(*T) *mcp.Meta) *T {
	c := *it
	m := meta(&c)
	*m = stripMeta(*m)
	return &c
}

func strippedResources(contents []*mcp.ResourceContents) []*mcp.ResourceContents {
	if contents == nil {
		return nil
	}
	out := make([]*mcp.ResourceContents, len(contents))
	for i, r := range contents {
		out[i] = strippedResource(r)
	}
	return out
}

func strippedResource(r *mcp.ResourceContents) *mcp.ResourceContents {
	if r == nil {
		return nil
	}
	return stripped1(r, func(d *mcp.ResourceContents) *mcp.Meta { return &d.Meta })
}

// errInputRequired ends a call whose upstream asked for input. The requests
// are not relayed, since nothing decides what an upstream asks of the agent,
// and the call is not sent again, since the plane admitted one.
const errInputRequired Error = "the upstream asked for input this gateway does not relay"

// complete is an upstream's answer to a call, a read or a prompt, with an
// answer that asks for input turned into errInputRequired.
func complete(res mcp.Result, err error) (mcp.Result, error) {
	if err == nil && needsInput(res) {
		return nil, errInputRequired
	}
	return res, err
}

// needsInput reports whether res is a call's, a read's or a prompt's answer
// that asks for input. An agent's client acts on input requests whatever
// resultType says, and a request state is only ever echoed in a retry, so
// either one asks, as input_required does.
func needsInput(res mcp.Result) bool {
	switch r := res.(type) {
	case *mcp.CallToolResult:
		return r != nil && asks(r.InputRequests, r.RequestState, r.NeedsInput())
	case *mcp.ReadResourceResult:
		return r != nil && asks(r.InputRequests, r.RequestState, r.NeedsInput())
	case *mcp.GetPromptResult:
		return r != nil && asks(r.InputRequests, r.RequestState, r.NeedsInput())
	}
	return false
}

func asks(requests mcp.InputRequestMap, state string, marked bool) bool {
	return requests != nil || state != "" || marked
}
