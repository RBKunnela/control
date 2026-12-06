package gatewayconfig

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/guardana/control/internal/checkpointkey"
	"github.com/guardana/control/internal/files"
)

// The bounds of evidence.checkpoint_interval. Below the floor a plane signs
// and writes a checkpoint for nearly every event; above the ceiling an hour
// of the trail stands unsealed.
const (
	MinCheckpointInterval = time.Second
	MaxCheckpointInterval = time.Hour
)

// CheckpointsOn reports whether the plane signs checkpoints over its trail.
func (c *Config) CheckpointsOn() bool { return c.Evidence.CheckpointKey != "" }

// checkCheckpoints refuses a checkpoint setting with no key to apply to, and
// with a key: no plane_id, which every checkpoint names, no floor directory,
// an interval outside its bounds, and a floor directory that shares a path
// with the spool or the hold journal, which a restore never writes (ADR-0096).
func (c *Config) checkCheckpoints() error {
	if !c.CheckpointsOn() {
		for _, key := range []string{"evidence.checkpoint_interval", "evidence.checkpoint_floor_dir"} {
			if c.wasSet(key) {
				return fmt.Errorf("%s: set, and evidence.checkpoint_key names no key for it to apply to", key)
			}
		}
		return nil
	}
	switch {
	case c.PlaneID == "":
		return errors.New("plane_id: evidence.checkpoint_key is set, and every checkpoint names the plane that signed it, so the plane needs an id (ADR-0096)")
	case c.Evidence.CheckpointFloorDir == "":
		return errors.New("evidence.checkpoint_floor_dir: evidence.checkpoint_key is set, and the plane keeps the last checkpoint it signed in a floor directory, so one is needed (ADR-0096)")
	case c.Evidence.CheckpointInterval < MinCheckpointInterval || c.Evidence.CheckpointInterval > MaxCheckpointInterval:
		return fmt.Errorf("evidence.checkpoint_interval: %v is outside %v to %v", c.Evidence.CheckpointInterval, MinCheckpointInterval, MaxCheckpointInterval)
	}
	floor := c.Resolve(c.Evidence.CheckpointFloorDir)
	for _, other := range []struct{ key, dir string }{
		{"evidence.dir", c.Evidence.Dir},
		{"approvals.hold_journal_dir", c.Approvals.HoldJournalDir},
	} {
		if other.dir == "" {
			continue
		}
		overlap, err := sharesDir(floor, c.Resolve(other.dir))
		if err != nil {
			return fmt.Errorf("evidence.checkpoint_floor_dir: %w", err)
		}
		if overlap {
			return fmt.Errorf("evidence.checkpoint_floor_dir: %s shares a path with %s %s; a restore raises the floor and never writes that directory",
				quoteValue(c.Evidence.CheckpointFloorDir), other.key, quoteValue(other.dir))
		}
	}
	return nil
}

// ReadCheckpointKey reads the checkpoint key evidence.checkpoint_key names,
// one seed line in checkpointkey's format and no other key format, once the
// file and every entry on its path are judged as the collector's
// credential file is: a regular file of one name, of the plane's account or
// root, that its group and others cannot reach, with no access control
// list. A refusal names the key and why, never the file's bytes.
func (c *Config) ReadCheckpointKey() (ed25519.PrivateKey, error) {
	if !c.CheckpointsOn() {
		return nil, errors.New("evidence.checkpoint_key: not set")
	}
	path := c.Resolve(c.Evidence.CheckpointKey)
	named, err := os.Lstat(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return nil, fmt.Errorf("evidence.checkpoint_key: %w", err)
	}
	if named.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("evidence.checkpoint_key: %w", errAuthorizationLink)
	}
	raw, _, err := readJudgedAs(path, judgeAuthorization, checkpointkey.MaxFileBytes)
	defer clear(raw)
	switch {
	case errors.Is(err, files.ErrTooLarge):
		return nil, fmt.Errorf("evidence.checkpoint_key: over %d bytes, so not a checkpoint key: %w", checkpointkey.MaxFileBytes, checkpointkey.ErrFormat)
	case err != nil:
		return nil, fmt.Errorf("evidence.checkpoint_key: %w", err)
	}
	key, err := checkpointkey.ParseSeed(raw)
	if err != nil {
		return nil, fmt.Errorf("evidence.checkpoint_key: %w", err)
	}
	return key, nil
}
