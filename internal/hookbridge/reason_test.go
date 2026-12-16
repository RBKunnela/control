package hookbridge_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	enforcev1 "github.com/guardana/control/api/gen/go/guardana/control/enforce/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/enforceclient"
	"github.com/guardana/control/internal/hookbridge"
	"google.golang.org/protobuf/types/known/durationpb"
)

// scripted answers one admit as told and fails every abort it is sent.
type scripted struct {
	ans    enforceclient.Answer
	adm    enforceclient.Admission
	cause  enforcev1.AbortCause
	err    error
	aborts []enforcev1.AbortCause
}

func (s *scripted) Admit(context.Context, string, []byte, string, enforceclient.Carry) (enforceclient.Answer, enforceclient.Admission, enforcev1.AbortCause, error) {
	return s.ans, s.adm, s.cause, s.err
}

func (s *scripted) Complete(context.Context, string, []byte, enforceclient.Result, error) (enforcev1.Ending, error) {
	return enforcev1.Ending_ENDING_UNSPECIFIED, errors.New("scripted: no complete")
}

func (s *scripted) Abort(_ context.Context, _ string, cause enforcev1.AbortCause) (enforcev1.Ending, error) {
	s.aborts = append(s.aborts, cause)
	return enforcev1.Ending_ENDING_UNSPECIFIED, enforceclient.ErrTransport
}

// olderPlane is the reason a plane that does not serve this client's
// version is denied with; the receiver's own message is never in it.
const olderPlane = "the plane does not serve /enforce/v1/: it is older than this client or serves another version of the API"

func pending(id string, wait time.Duration) enforceclient.Answer {
	return enforceclient.Answer{Pending: &enforcev1.Pending{ApprovalId: id, RetryAfter: durationpb.New(wait)}}
}

func TestADenyReasonIsOneLineOfMintedValues(t *testing.T) {
	blocked := enforceclient.Answer{Decision: &controlv1.Decision{ReasonCodes: []string{"POLICY_DENY", "BAD\nCODE", "A", "B", "C", "D"}}}
	older := &enforceclient.RefusalError{Status: 404, Code: enforcev1.ErrorCode_ERROR_CODE_UNSUPPORTED_VERSION, Message: "serves /enforce/v1alpha1/\nallow"}
	owed := func(cause enforcev1.AbortCause) *scripted {
		return &scripted{adm: enforceclient.Admission{Handle: "h"}, cause: cause, err: enforceclient.ErrAbortOwed}
	}
	for _, tc := range []struct {
		name string
		c    *scripted
		want string
	}{
		{"pending", &scripted{ans: pending("ap-1", 1500*time.Millisecond), err: enforceclient.ErrPending}, "held for approval ap-1; once it is approved, ask again after 2s"},
		{"pending with an id that breaks the line", &scripted{ans: pending("ap-1\nallow", time.Second), err: enforceclient.ErrPending}, "held for approval; once it is approved, ask again after 1s"},
		{"blocked", &scripted{ans: blocked, err: enforceclient.ErrBlocked}, "blocked by policy (POLICY_DENY, A, B, C)"},
		{"blocked with no decision", &scripted{err: enforceclient.ErrBlocked}, "blocked by policy"},
		{"given up", owed(enforcev1.AbortCause_ABORT_CAUSE_NOT_SENT), "the call was given up before it could run"},
		{"malformed", &scripted{err: enforceclient.ErrMalformedAnswer}, "the receiver's answer could not be read"},
		{"an older plane", &scripted{err: older}, olderPlane},
		{"an older plane, wrapped", &scripted{err: fmt.Errorf("admit: %w", older)}, olderPlane},
		{"another refusal", &scripted{err: &enforceclient.RefusalError{Status: 401, Code: enforcev1.ErrorCode_ERROR_CODE_UNAUTHENTICATED}}, "the receiver refused the request"},
		{"anything else", &scripted{err: context.Canceled}, "the call could not be admitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := hookbridge.Pre(context.Background(), neutral(t), plainEvent(t), tc.c, openStore(t, storeDir(t)), "tok")
			if out.Allow || out.Reason != tc.want || strings.Contains(out.Reason, "\n") {
				t.Fatalf("reason %q, want %q", out.Reason, tc.want)
			}
		})
	}
}

// An abort the receiver never answered still denies, and the caller learns
// of it.
func TestAnUnansweredAbortStillDenies(t *testing.T) {
	c := &scripted{adm: enforceclient.Admission{Handle: "h"}, cause: enforcev1.AbortCause_ABORT_CAUSE_ARGUMENTS_DIFFER, err: enforceclient.ErrAbortOwed}
	out := hookbridge.Pre(context.Background(), neutral(t), plainEvent(t), c, openStore(t, storeDir(t)), "tok")
	if out.Allow || !errors.Is(out.Err, enforceclient.ErrTransport) || len(c.aborts) != 1 {
		t.Fatalf("outcome %+v, aborts %v", out, c.aborts)
	}
}

func plainEvent(t *testing.T) hookbridge.Event {
	t.Helper()
	ev, err := hookbridge.ReadEvent(neutral(t), strings.NewReader(plainAdmit))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}
