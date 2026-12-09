package gatewayconfig

import "fmt"

// signedKeys is every key only the signed authority reads, but plane_id,
// which checkpoints read too.
var signedKeys = []string{
	"plane_id", "approvals.inbox_dir", "trust.root_public_key", "trust.roster", "trust.roster_id", "trust.floor_dir",
	"operators.authenticator.kind", "operators.authorizer.kind",
}

// checkSignedKey requires key under the signed authority and refuses it
// under any other, but plane_id where checkpoints are on.
func (c *Config) checkSignedKey(key string) error {
	set := c.show(key) != ""
	switch {
	case c.Approvals.Authority == AuthoritySigned && !set:
		return fmt.Errorf("%s: the %s authority needs it, and it has no default (ADR-0073)", key, AuthoritySigned)
	case key == "plane_id" && c.CheckpointsOn():
	case key == "plane_id" && set && c.Approvals.Authority != AuthoritySigned:
		return fmt.Errorf("%s: only the %s authority reads it, or a plane that signs checkpoints, and the authority is %s with no evidence.checkpoint_key (ADR-0096)",
			key, AuthoritySigned, c.Approvals.Authority)
	case c.Approvals.Authority != AuthoritySigned && set:
		return fmt.Errorf("%s: only the %s authority reads it, and the authority is %s", key, AuthoritySigned, c.Approvals.Authority)
	}
	return nil
}

// checkSignedKeys requires under the signed authority every key it reads,
// and refuses each of them under any other: a key that applies to nothing is
// a setting the operator believes is in force. plane_id is read by
// checkpoints under any authority (ADR-0096).
func (c *Config) checkSignedKeys() error {
	for _, key := range signedKeys {
		if err := c.checkSignedKey(key); err != nil {
			return err
		}
	}
	if err := c.checkSignedPause(); err != nil {
		return err
	}
	if c.Approvals.Authority != AuthoritySigned {
		return nil
	}
	inbox := c.Resolve(c.Approvals.InboxDir)
	for _, other := range []struct{ key, dir string }{
		{"evidence.dir", c.Resolve(c.Evidence.Dir)},
		{"approvals.dir", c.Resolve(c.Approvals.Dir)},
		{"approvals.hold_journal_dir", c.Resolve(c.Approvals.HoldJournalDir)},
	} {
		overlap, err := sharesDir(inbox, other.dir)
		if err != nil {
			return fmt.Errorf("approvals.inbox_dir: %w", err)
		}
		if overlap {
			return fmt.Errorf("approvals.inbox_dir: %q shares a path with %s %q; operators write the inbox, and the plane alone writes the other (ADR-0073)",
				c.Approvals.InboxDir, other.key, other.dir)
		}
	}
	return nil
}

// show is the value of the scalar key at path, as doctor prints it.
func (c *Config) show(path string) string {
	for _, f := range configFields {
		if f.path == path {
			return f.show(c)
		}
	}
	return ""
}
