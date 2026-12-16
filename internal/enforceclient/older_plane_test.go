package enforceclient_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	enforcev1 "github.com/guardana/control/api/gen/go/guardana/control/enforce/v1"
	"github.com/guardana/control/internal/enforceclient"
)

// TestAPlaneThatServesAnotherVersionFailsClosedAndIsNamed: a plane that
// refuses /enforce/v1/admit as another version, as one serving only
// v1alpha1 does, runs nothing, gets nothing more sent, and the error says
// the plane does not serve this client's version.
func TestAPlaneThatServesAnotherVersionFailsClosedAndIsNamed(t *testing.T) {
	v := findVector(t, loadVectors(t), "admit-refusal-older-plane")
	r := &receiver{answers: []scripted{answer(enforceclient.PathAdmit, v.Status, *v.Raw)}, cancel: func() {}}
	c := referenceClient(t, serve(t, r), vectorToken)
	ran := false
	_, err := c(context.Background(), vectorTool, []byte(vectorArguments), func(context.Context, []byte) (enforceclient.Result, error) {
		ran = true
		return enforceclient.Result{Status: enforcev1.CompletionStatus_COMPLETION_STATUS_SUCCESS}, nil
	})
	var refusal *enforceclient.RefusalError
	if ran || !errors.As(err, &refusal) || refusal.Code != enforcev1.ErrorCode_ERROR_CODE_UNSUPPORTED_VERSION {
		t.Fatalf("ran %v, returned %v", ran, err)
	}
	if n := len(r.requests()); n != 1 {
		t.Fatalf("%d requests sent", n)
	}
	if !strings.Contains(err.Error(), "the plane does not serve /enforce/v1/") || !strings.Contains(err.Error(), "older") {
		t.Fatalf("the error does not name the version: %v", err)
	}
}

// Only that code names the version: another refusal does not blame it.
func TestOnlyAnUnsupportedVersionNamesTheVersion(t *testing.T) {
	for code := range enforcev1.ErrorCode_name {
		e := &enforceclient.RefusalError{Status: http.StatusNotFound, Code: enforcev1.ErrorCode(code), Message: "m"}
		named := strings.Contains(e.Error(), "/enforce/v1/")
		if named != (enforcev1.ErrorCode(code) == enforcev1.ErrorCode_ERROR_CODE_UNSUPPORTED_VERSION) {
			t.Errorf("%s: names the version %v: %v", enforcev1.ErrorCode(code), named, e)
		}
	}
}
