package gatewayconfig

import (
	"os"
	"strings"
	"testing"
)

// TestCheckPlaneIDIsTheRuleALoadHoldsPlaneIdTo: CheckPlaneID refuses what a
// load refuses as plane_id and takes what it takes, an inner space included.
func TestCheckPlaneIDIsTheRuleALoadHoldsPlaneIdTo(t *testing.T) {
	for id, ok := range map[string]bool{
		"plane-1":                  true,
		"pl ane":                   true,
		" plane":                   false,
		"plane ":                   false,
		"pl\u00a0ane":              false,
		"plane\u200b":              false,
		"plane\x7f":                false,
		"pl\u2028ane":              false,
		"plane\ufe0f":              false,
		"\xffplane":                false,
		strings.Repeat("p", 1<<12): false,
	} {
		_, loadErr := Load(withCheckpoints(t, id, "", "checkpoint-floor"), os.Environ())
		checkErr := CheckPlaneID(id)
		if (loadErr == nil) != ok || (checkErr == nil) != ok {
			t.Errorf("plane_id %q: load %v, CheckPlaneID %v; want taken %v", id, loadErr, checkErr, ok)
		}
		if !ok && (loadErr == nil || !strings.HasPrefix(loadErr.Error(), "plane_id: ") || checkErr == nil ||
			!strings.HasPrefix(checkErr.Error(), "plane_id: ")) {
			t.Errorf("plane_id %q: a refusal that does not name plane_id: load %v, CheckPlaneID %v", id, loadErr, checkErr)
		}
	}
}
