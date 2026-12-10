package reaction

import "testing"

// TestTheTextScanFindsEveryUnpairedSurrogate holds the scan to each way an
// escape can leave a surrogate unpaired, and to the pairs and the escaped
// backslashes it must pass.
func TestTheTextScanFindsEveryUnpairedSurrogate(t *testing.T) {
	for in, want := range map[string]bool{
		`"\ud800"`:             true,
		`"\udbff"`:             true,
		`"\udc00"`:             true,
		`"\udfff"`:             true,
		`"\udc00\udc00"`:       true,
		`"\udc00\ud800"`:       true,
		`"\ud800\u0041"`:       true,
		`"\ud800\ud800"`:       true,
		`"\ud800\\udc00"`:      true,
		`"\\\ud800"`:           true,
		`"\ud800\udc00\udc00"`: true,
		`"\ud800\udc00"`:       false,
		`"\udbff\udfff"`:       false,
		`"\ud83d\ude00"`:       false,
		`"\ud7ff\ue000"`:       false,
		`"\\ud800"`:            false,
		`"\u0041"`:             false,
		`"plain"`:              false,
	} {
		if got := unpairedSurrogate([]byte(in)); got != want {
			t.Errorf("unpairedSurrogate(%s) = %v, want %v", in, got, want)
		}
	}
}
