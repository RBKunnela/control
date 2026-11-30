package gatewayconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// loadAuthenticator loads the document with the authenticator's two keys set
// through the environment where the value is not empty.
func loadAuthenticator(t *testing.T, doc, kind, file string) (*Config, error) {
	t.Helper()
	path := writeDocument(t, doc)
	if kind != "" {
		setEnv(t, "listener.authenticator.kind", kind)
	}
	if file != "" {
		setEnv(t, "listener.authenticator.token_file", file)
	}
	return Load(path, os.Environ())
}

// TestTheAuthenticatorIsNoneUnlessATokenFileIsNamed: silent, the kind is
// none and no file is named; token_file with a file loads, the file resolved
// against the configuration's directory.
func TestTheAuthenticatorIsNoneUnlessATokenFileIsNamed(t *testing.T) {
	cfg, err := loadAuthenticator(t, compose(""), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listener.AuthenticatorKind != "none" || cfg.Listener.AuthenticatorTokenFile != "" {
		t.Errorf("a silent configuration reads as %q, %q", cfg.Listener.AuthenticatorKind, cfg.Listener.AuthenticatorTokenFile)
	}
	for _, kind := range []string{"stateless_http", "stateful_http"} {
		doc := strings.Replace(compose(""), "kind: stateless_http", "kind: "+kind, 1)
		cfg, err := loadAuthenticator(t, doc, "token_file", "tokens")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if cfg.Listener.AuthenticatorKind != "token_file" || filepath.Base(cfg.Resolve(cfg.Listener.AuthenticatorTokenFile)) != "tokens" {
			t.Errorf("%s: %+v", kind, cfg.Listener)
		}
	}
}

// TestTheAuthenticatorKeysRefuseWhatTheyCannotServe: token_file without a
// file, a file under none, token_file on stdio, on the enforcement API and
// under the signed authority, and a kind this build lacks are refused, each
// naming its key; none on each, and token_file under directory, load.
func TestTheAuthenticatorKeysRefuseWhatTheyCannotServe(t *testing.T) {
	stdio := strings.Replace(without(t, "  address: 127.0.0.1:8080"), "kind: stateless_http", "kind: stdio", 1)
	for name, c := range map[string]struct {
		doc, kind, file string
		want            []string
	}{
		"token_file without a file": {compose(""), "token_file", "", []string{"listener.authenticator.token_file", "token_file"}},
		"a file under none":         {compose(""), "none", "tokens", []string{"listener.authenticator.token_file", "none"}},
		"a file with the kind left": {compose(""), "", "tokens", []string{"listener.authenticator.token_file", "none"}},
		"token_file on stdio":       {stdio, "token_file", "tokens", []string{"listener.authenticator.kind", "stdio"}},
		"token_file on the enforcement API": {enforceDocument, "token_file", "tokens",
			[]string{"listener.authenticator.kind", "enforce_api"}},
		"another kind": {compose(""), "oauth", "", []string{"listener.authenticator.kind"}},
		"token_file under signed": {compose(signedBlock), "token_file", "tokens",
			[]string{"listener.authenticator.kind", "signed"}},
	} {
		_, err := loadAuthenticator(t, c.doc, c.kind, c.file)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not say %q", name, err, want)
			}
		}
	}
	for name, doc := range map[string]string{"stdio": stdio, "enforce_api": enforceDocument, "signed": compose(signedBlock)} {
		if _, err := loadAuthenticator(t, doc, "none", ""); err != nil {
			t.Errorf("none on %s was refused: %v", name, err)
		}
	}
	if _, err := loadAuthenticator(t, compose(fileProvider), "token_file", "tokens"); err != nil {
		t.Errorf("token_file under the directory authority was refused: %v", err)
	}
}

func TestTheAuthenticatorKeysAreListed(t *testing.T) {
	fields := Fields()
	kind := slices.IndexFunc(fields, func(f Field) bool { return f.Path == "listener.authenticator.kind" })
	file := slices.IndexFunc(fields, func(f Field) bool { return f.Path == "listener.authenticator.token_file" })
	if kind < 0 || file < 0 {
		t.Fatalf("the keys are not listed: %d, %d", kind, file)
	}
	if f := fields[kind]; f.Default != "none" || !slices.Equal(f.Values, []string{"none", "token_file"}) || f.Required {
		t.Errorf("the kind is listed as %+v", f)
	}
	if f := fields[file]; !f.File || f.Default != "" || f.Required {
		t.Errorf("the file is listed as %+v", f)
	}
}
