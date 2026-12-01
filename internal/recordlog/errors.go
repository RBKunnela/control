package recordlog

// Error is a refusal a consumer of the port matches with errors.Is, whatever
// the kind. They are constants, so no other code in the binary can reassign
// one and turn a refusal into a pass.
type Error string

// Error returns the refusal's text.
func (e Error) Error() string { return string(e) }

const (
	// ErrKind is a kind the opener does not know, the zero Kind included.
	ErrKind Error = "recordlog: unknown kind"
	// ErrConfig is a configuration no log opens with.
	ErrConfig Error = "recordlog: the configuration is refused"
	// ErrBinding is a log bound to another tenant or project.
	ErrBinding Error = "recordlog: the log is bound to another tenant or project"
	// ErrLogKind is a log that holds another kind of record than its opener
	// was given.
	ErrLogKind Error = "recordlog: the log holds another kind of record"
	// ErrBudget is an append the log's byte bound refuses, or any append to a
	// log opened with no bound.
	ErrBudget Error = "recordlog: the log is at its byte bound; an operator prunes sealed segments"
	// ErrFull is a seal past the most segments the log names.
	ErrFull Error = "recordlog: the log names the most segments it may"
	// ErrLines is an append that is not whole lines.
	ErrLines Error = "recordlog: an append is whole lines, each ending in a newline"
	// ErrPrune is a prune that names no sealed segment, or the live one, and
	// an open of a segment that is neither sealed nor live.
	ErrPrune Error = "recordlog: a prune names sealed segments only"
	// ErrClosed is a call on a log that is closed.
	ErrClosed Error = "recordlog: the log is closed"
	// ErrFailed is a call on a log a seal or a prune left part way, whose live
	// segment changed under it, or whose read-back found a line other than it
	// wrote: until it is opened again the log takes nothing more.
	ErrFailed Error = "recordlog: a seal or a prune stopped part way, or a segment changed; open the log again"
	// ErrMoved is a segment that a seal or a prune moved between the read of
	// the log and the open of the segment.
	ErrMoved Error = "recordlog: the segment moved while it was opened"
	// ErrHoldingUnknown is a holding state of unknown asked as held or free.
	ErrHoldingUnknown Error = "recordlog: whether a writer holds the log is unknown"
)
