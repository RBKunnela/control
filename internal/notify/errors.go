package notify

// Error is a refusal by this package, matched with errors.Is. They are
// constants, so no other code in the binary can reassign one and turn a
// refusal into a pass.
type Error string

// Error returns the refusal's text.
func (e Error) Error() string { return string(e) }

const (
	// ErrUnsupported is a platform with no permission bits, no file lock or
	// no process group, so the state cannot be judged or held and a program
	// cannot be killed with what it started.
	ErrUnsupported Error = "notify: this platform cannot hold the state or kill a program's group"
	// ErrOptions is an option missing or out of range.
	ErrOptions Error = "notify: an option is missing or out of range"
	// ErrStateMode is a state directory or file the group or others may
	// reach.
	ErrStateMode Error = "notify: the state gives the group or others access"
	// ErrOwner is a state directory or file another account owns, or one
	// whose owner the platform does not name.
	ErrOwner Error = "notify: the state is not owned by this process's account"
	// ErrNotInitialised is a state directory without its marker, used
	// without asking for init.
	ErrNotInitialised Error = "notify: the state directory is not initialised; init delivers every alert again"
	// ErrInitialised is init asked for over a state that has its marker.
	ErrInitialised Error = "notify: the state directory is initialised already"
	// ErrState is a state this package does not leave: a marker it did not
	// write, a missing or linked file, or a delivered list with a line it
	// does not write.
	ErrState Error = "notify: the state is damaged"
	// ErrLocked is a state another run holds.
	ErrLocked Error = "notify: the state is held by another run"
	// ErrOtherLog is a findings log that is not the one the state recorded:
	// a log of segments of another log id, a single-file log of another
	// first line, a single-file log under a state that marks a log of
	// segments, or one holding no line under a state that recorded a log.
	ErrOtherLog Error = "notify: the findings log is not the one this state delivers from"
	// ErrTooLarge is a delivered list past MaxDeliveredBytes, or a mark that
	// would take it past.
	ErrTooLarge Error = "notify: the delivered list is past its bound"
	// ErrChanged is a findings log line that is not the record read for it:
	// the file changed under the run.
	ErrChanged Error = "notify: the findings log changed under the run"
	// ErrMark is a mark that did not reach the disk. The program exited 0,
	// so the next run delivers that record again; this run stops.
	ErrMark Error = "notify: a delivery could not be marked"
	// ErrTimeout is a program still running at the timeout, killed with its
	// process group.
	ErrTimeout Error = "notify: the program did not exit within the timeout"
	// ErrNotice is a line that is not a notifier/v1alpha1 notice.
	ErrNotice Error = "notify: not a notifier/v1alpha1 notice"
	// ErrTimestamp is a signature timestamp that is not decimal seconds.
	ErrTimestamp Error = "notify: the signature timestamp is not decimal seconds"
	// ErrWindow is a signature timestamp further from the receiver's clock
	// than ReceiverWindow.
	ErrWindow Error = "notify: the signature timestamp is outside the receiver's window"
	// ErrSignature is a signature the key does not give the timestamp and
	// body.
	ErrSignature Error = "notify: the signature does not verify"
	// ErrNotLoopback is a plain http webhook whose address is not loopback.
	ErrNotLoopback Error = "notify: plain http goes only to a loopback address"
	// ErrRedirect is a webhook answer that redirects; it is never followed.
	ErrRedirect Error = "notify: the webhook redirected, and a redirect is never followed"
	// ErrStatus is a webhook answer outside 2xx.
	ErrStatus Error = "notify: the webhook answered outside 2xx"
	// ErrCredential is a credential file refused: a link, not this
	// account's, reachable by the group or others, empty or malformed.
	ErrCredential Error = "notify: the credential file is refused"
	// ErrHeldWritable is an approvals directory, or a record in it, this
	// account may write: under the directory authority that account
	// approves, and a notifier holds no approval authority.
	ErrHeldWritable Error = "notify: this account may write the approvals directory"
	// ErrHeld is a held call that could not be read or made into a notice.
	ErrHeld Error = "notify: a held call could not be read"
	// ErrPlaneStopped is an approvals directory no plane held when it was
	// listed, or holds no longer: no further held call of it is announced,
	// since an answer may wait in the plane's inbox and a stopped plane
	// resumes none of its calls.
	ErrPlaneStopped Error = "notify: no plane holds the approvals directory, so no further held call was announced"
)
