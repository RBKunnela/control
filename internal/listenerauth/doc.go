// Package listenerauth declares the listener authenticator port: which
// principal a bearer token presented to an MCP listener names, if any. Its
// token_file kind reads a file of token digests at start and compares a
// token with every line; it imports no SDK, and the gateway binary adapts it
// to the MCP library's bearer check.
package listenerauth
