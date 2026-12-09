package gatewayconfig

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/policykey"
)

// withCheckpoints sets the checkpoint keys through the environment over the
// document, plane_id among them unless plane is empty.
func withCheckpoints(t *testing.T, plane, interval, floor string) string {
	t.Helper()
	path := write(t, "")
	setEnv(t, "evidence.checkpoint_key", "checkpoint.key")
	if plane != "" {
		setEnv(t, "plane_id", plane)
	}
	if interval != "" {
		setEnv(t, "evidence.checkpoint_interval", interval)
	}
	if floor != "" {
		setEnv(t, "evidence.checkpoint_floor_dir", floor)
	}
	return path
}

// TestCheckpointKeysAreHeldToTheirKey: with a key, plane_id and a floor
// directory are required, the interval holds at 1s and 1h and is refused a
// nanosecond past either, and the floor stays out of the spool. Each refusal
// names its key.
func TestCheckpointKeysAreHeldToTheirKey(t *testing.T) {
	cases := []struct {
		name, plane, interval, floor, key string
		ok                                bool
	}{
		{"whole, at the default interval", "plane-1", "", "checkpoint-floor", "", true},
		{"no plane_id", "", "", "checkpoint-floor", "plane_id", false},
		{"no floor directory", "plane-1", "", "", "evidence.checkpoint_floor_dir", false},
		{"an interval of 1s", "plane-1", "1s", "checkpoint-floor", "", true},
		{"an interval just under 1s", "plane-1", "999999999ns", "checkpoint-floor", "evidence.checkpoint_interval", false},
		{"an interval of 1h", "plane-1", "1h", "checkpoint-floor", "", true},
		{"an interval just over 1h", "plane-1", "3600000000001ns", "checkpoint-floor", "evidence.checkpoint_interval", false},
		{"a floor inside the spool", "plane-1", "", "spool/floor", "evidence.checkpoint_floor_dir", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(withCheckpoints(t, c.plane, c.interval, c.floor), os.Environ())
			switch {
			case c.ok && err != nil:
				t.Errorf("refused: %v", err)
			case !c.ok && err == nil:
				t.Error("accepted")
			case !c.ok && !strings.HasPrefix(err.Error(), c.key+": "):
				t.Errorf("the refusal does not name %s: %v", c.key, err)
			}
		})
	}
	cfg := load(t, withCheckpoints(t, "plane-1", "", "checkpoint-floor"))
	if cfg.Evidence.CheckpointInterval.String() != "1m0s" || !cfg.CheckpointsOn() {
		t.Errorf("the default interval is %v, checkpoints on %t", cfg.Evidence.CheckpointInterval, cfg.CheckpointsOn())
	}
}

// TestCheckpointSettingsWithNoKeyAreRefused: the interval and the floor
// directory, set with no key to apply to, are each refused naming
// themselves; with neither, checkpoints are off.
func TestCheckpointSettingsWithNoKeyAreRefused(t *testing.T) {
	for key, value := range map[string]string{"evidence.checkpoint_interval": "5s", "evidence.checkpoint_floor_dir": "floor"} {
		t.Run(key, func(t *testing.T) {
			path := write(t, "")
			setEnv(t, key, value)
			if _, err := Load(path, os.Environ()); err == nil || !strings.HasPrefix(err.Error(), key+": ") {
				t.Errorf("%s with no key: %v", key, err)
			}
		})
	}
	if load(t, write(t, "")).CheckpointsOn() {
		t.Error("a configuration with no key signs checkpoints")
	}
}

// TestAPlaneIDWithNoReaderNamesBoth: outside the signed authority and with
// no checkpoint key, plane_id is refused naming both of its readers, so an
// operator who drops the key on a rollback learns to drop plane_id too.
func TestAPlaneIDWithNoReaderNamesBoth(t *testing.T) {
	path := write(t, "")
	setEnv(t, "plane_id", "plane-1")
	_, err := Load(path, os.Environ())
	if err == nil {
		t.Fatal("plane_id with no reader was accepted")
	}
	for _, want := range []string{"plane_id: ", "signed authority", "signs checkpoints", "evidence.checkpoint_key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}

// TestTheCheckpointKeyIsReadAsACredentialFile: a key file of mode 0600 reads
// as the key it holds; one its group or others may read, a link to one, a
// file with a second name, and one that holds no key are refused, each
// naming the key and none quoting the file; the same key as a policy key
// file is refused for its format.
func TestTheCheckpointKeyIsReadAsACredentialFile(t *testing.T) {
	path := withCheckpoints(t, "plane-1", "", "checkpoint-floor")
	cfg := load(t, path)
	keyPath := filepath.Join(filepath.Dir(path), "checkpoint.key")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := checkpointkey.FormatSeed(priv)
	if err := os.WriteFile(keyPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := cfg.ReadCheckpointKey()
	if err != nil || !pub.Equal(got.Public()) {
		t.Fatalf("ReadCheckpointKey = %v; want the key written", err)
	}
	refused := func(name string) {
		t.Helper()
		if _, err := cfg.ReadCheckpointKey(); err == nil || !strings.HasPrefix(err.Error(), "evidence.checkpoint_key: ") ||
			strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), string(seed[:20])) {
			t.Errorf("%s: ReadCheckpointKey = %v", name, err)
		}
	}
	mustDo(t, os.Chmod(keyPath, 0o640)) //nolint:gosec // G302: the mode under test
	refused("mode 0640")
	mustDo(t, os.Chmod(keyPath, 0o600))
	second := filepath.Join(filepath.Dir(path), "second.key")
	mustDo(t, os.Link(keyPath, second))
	refused("a second name")
	mustDo(t, os.Remove(keyPath))
	mustDo(t, os.Symlink(second, keyPath))
	refused("a link")
	mustDo(t, os.Remove(keyPath))
	mustDo(t, os.WriteFile(keyPath, []byte("not a key\n"), 0o600))
	refused("no key")
	pem, err := policykey.MarshalPrivate(priv)
	mustDo(t, err)
	mustDo(t, os.Remove(keyPath))
	mustDo(t, os.WriteFile(keyPath, pem, 0o600))
	if _, err := cfg.ReadCheckpointKey(); !errors.Is(err, checkpointkey.ErrFormat) {
		t.Errorf("the same key as a policy key file: ReadCheckpointKey = %v, want ErrFormat", err)
	}
}

// mustDo fails the test at once on err, a step setting a case up.
func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
