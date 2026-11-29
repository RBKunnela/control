// Package recordlog declares the record log port: whole lines kept in
// numbered segments, written through Log and read through Reader. It names
// no kind's files or handles, so a kind, such as internal/segmentlog's
// segments, implements both and brings no reader of its own to a consumer.
package recordlog
