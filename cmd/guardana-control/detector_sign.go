package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	ondisk "github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

const (
	detectorSignName = "detector sign"
	detectorSignForm = "--key <file> --out <file> [--roster <f> --root-key <f>]\n      <descriptor.json>"
)

// descriptorFileMode is the mode detector sign writes with: a signed
// descriptor is public, as a signed route is.
const descriptorFileMode fs.FileMode = 0o644

type detectorSignArgs struct{ key, out, roster, rootKey string }

func detectorSignFlags(command string, out io.Writer) (*flag.FlagSet, *detectorSignArgs) {
	flags := commandFlags(command, out)
	a := &detectorSignArgs{}
	flags.StringVar(&a.key, "key", "", "the private key file of the route key, or the operator's on a signed layout")
	flags.StringVar(&a.out, "out", "", "the signed descriptor file to write, replacing only a signed descriptor")
	flags.StringVar(&a.roster, "roster", "", "the plane's trust.roster, on a signed layout, naming the operator who signs")
	flags.StringVar(&a.rootKey, "root-key", "", "the plane's trust.root_public_key, which the roster has to verify under")
	return flags, a
}

func detectorSignFlagSet(command string, out io.Writer) *flag.FlagSet {
	flags, _ := detectorSignFlags(command, out)
	return flags
}

func detectorSignCommand(args []string, stdout, stderr io.Writer) int {
	flags, a := detectorSignFlags(detectorSignName, io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || a.key == "" || a.out == "" || (a.roster == "") != (a.rootKey == "") {
		return usageError(stderr, detectorSignName,
			"takes --key and --out, --roster and --root-key together or neither, then one descriptor document, with every flag before it")
	}
	return detectorSign(*a, flags.Arg(0), time.Now(), stdout, stderr)
}

// detectorSign refuses in a fixed order and writes nothing on any refusal:
// the document, the output path, the key, a descriptor expired at now, the
// roster's judgement of the signer and the detector key, then the signature. A document refused is
// refused before the key file is opened.
func detectorSign(a detectorSignArgs, document string, now time.Time, stdout, stderr io.Writer) int {
	if err := policykey.CheckPlatform(); err != nil {
		return fail(stderr, detectorSignName, err)
	}
	members, err := descriptorMembers(document)
	if err != nil {
		return fail(stderr, detectorSignName, fmt.Errorf("document %s: %w", document, err))
	}
	out := filepath.Clean(a.out)
	judged, err := checkDescriptorOut(out)
	if err != nil {
		return fail(stderr, detectorSignName, err)
	}
	key, err := policykey.ReadPrivate(a.key)
	if err != nil {
		return fail(stderr, detectorSignName, fmt.Errorf("--key: %w", err))
	}
	defer clear(key)
	signer := publicHalf(key)
	if a.roster != "" {
		members["alg"], members["keyId"] = string(trust.AlgEd25519), policykey.KeyID(signer)
	}
	body, d, err := descriptorBody(members)
	if err != nil {
		return fail(stderr, detectorSignName, fmt.Errorf("document %s: %w", document, err))
	}
	if !now.Before(d.ExpiresAt()) {
		return fail(stderr, detectorSignName, fmt.Errorf("document %s: the descriptor has expired: expires_at %s is not after now, %s",
			document, d.ExpiresAt().UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)))
	}
	if err := judgeSigner(a, d, signer, now, stderr); err != nil {
		return fail(stderr, detectorSignName, err)
	}
	raw, err := signDescriptor(body, key)
	if err != nil {
		return fail(stderr, detectorSignName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), outLockWait)
	defer cancel()
	if err := ondisk.ReplaceJudged(ctx, filepath.Dir(out), filepath.Base(out), raw, descriptorFileMode, judged); err != nil {
		return fail(stderr, detectorSignName, fmt.Errorf("--out %s: %w", out, err))
	}
	lines := "detector_id: " + d.DetectorID() + "\n" +
		"tenant: " + d.Tenant() + "\n" +
		"project: " + d.Project() + "\n" +
		"serial: " + strconv.FormatInt(d.Serial(), 10) + "\n" +
		"digest: " + d.Digest() + "\n" +
		"expires_at: " + d.ExpiresAt().UTC().Format(time.RFC3339) + "\n" +
		"key_id: " + policykey.KeyID(signer) + "\n" +
		"out: " + oneLine(out) + "\n"
	if _, err := io.WriteString(stdout, lines); err != nil {
		return fail(stderr, detectorSignName, fmt.Errorf("writing to standard output: %w; the descriptor was written to %s", err, out))
	}
	return exitOK
}

// descriptorMembers reads the document at path as one JSON object. The
// signer members are the command's to add, so a document naming either is
// refused.
func descriptorMembers(path string) (map[string]any, error) {
	raw, err := ondisk.ReadRegular(path, detector.MaxDescriptorFileBytes, 0)
	if err != nil {
		return nil, err
	}
	c, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		return nil, err
	}
	var members map[string]any
	dec := json.NewDecoder(bytes.NewReader(c))
	dec.UseNumber()
	if err := dec.Decode(&members); err != nil || members == nil {
		return nil, errors.New("not one JSON object")
	}
	for _, name := range []string{"alg", "keyId"} {
		if _, ok := members[name]; ok {
			return nil, fmt.Errorf("names %s, which detector sign adds for an operator's signature", name)
		}
	}
	return members, nil
}

// descriptorBody is members as a descriptor's canonical body, and the
// descriptor it reads as, refusing what detector.ReadDescriptor refuses.
func descriptorBody(members map[string]any) ([]byte, detector.Descriptor, error) {
	body, err := canon.Canonicalize(members)
	if err != nil {
		return nil, detector.Descriptor{}, err
	}
	d, err := detector.ReadDescriptor(body)
	if err != nil {
		return nil, detector.Descriptor{}, errors.New("not a detector descriptor: a member missing, unknown or out of form, " +
			"a detector id that is not 1 to 64 bytes of [a-z0-9._-] or is " + detector.Builtin + ", or an expires_at not after its not_before")
	}
	return body, d, nil
}

// judgeSigner refuses a detector key that is the signer's own and, on a
// signed layout, a signer the roster does not name as an operator with the
// admin level over the descriptor's tenant and project, and a detector key
// the roster names: detector.Verify refuses each.
func judgeSigner(a detectorSignArgs, d detector.Descriptor, signer ed25519.PublicKey, now time.Time, stderr io.Writer) error {
	if policykey.SameKey(d.PublicKey(), signer) {
		return errors.New("the descriptor's public_key is the key that signs it; a detector signs its batches with a key of its own")
	}
	if a.roster == "" {
		return nil
	}
	doc, err := readRosterAt(a.roster, a.rootKey, &rosterNote{w: stderr, command: detectorSignName}, now)
	if err != nil {
		return err
	}
	admin := false
	for _, k := range doc.Keys() {
		if k.ID() == policykey.KeyID(d.PublicKey()) {
			return fmt.Errorf("--roster: the descriptor's public_key is the roster's key %s; a detector's key may speak for no operator", k.ID())
		}
		admin = admin || (k.ID() == policykey.KeyID(signer) && administers(k, d))
	}
	if !admin {
		return fmt.Errorf("--roster: the key %s is no operator of roster %s with the admin level over tenant %s project %s",
			policykey.KeyID(signer), oneLine(doc.ID()), d.Tenant(), d.Project())
	}
	return nil
}

// administers reports whether the roster key k is an operator's with the
// admin level over the descriptor's tenant and project.
func administers(k trust.Key, d detector.Descriptor) bool {
	if k.Role() != trust.RoleOperator {
		return false
	}
	for _, g := range k.Grants() {
		if g.Tenant == d.Tenant() && g.Project == d.Project() && g.Level >= trust.LevelAdmin {
			return true
		}
	}
	return false
}

// signDescriptor is the envelope of body signed with key under the
// descriptor's payload type.
func signDescriptor(body []byte, key ed25519.PrivateKey) ([]byte, error) {
	sig, err := bundle.SignBytesAs(detector.DescriptorPayloadType, body, key)
	if err != nil {
		return nil, fmt.Errorf("--key: %w", err)
	}
	return policykey.MarshalEnvelope(policy.StatementEnvelope{PayloadType: detector.DescriptorPayloadType, Payload: body,
		Signatures: []policy.StatementSignature{{KeyID: policykey.KeyID(publicHalf(key)), Signature: sig}}}, detector.MaxDescriptorFileBytes)
}

// checkDescriptorOut refuses an output path whose directory is missing, and
// one that exists and is not a regular file holding a descriptor's
// envelope: detector sign replaces an earlier descriptor and nothing else.
func checkDescriptorOut(out string) (fs.FileInfo, error) {
	info, err := os.Lstat(out)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := ondisk.CheckDir(filepath.Dir(out), 0); err != nil {
			return nil, fmt.Errorf("--out %s: %w", out, err)
		}
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("--out %s: %w", out, err)
	}
	notOne := fmt.Errorf("--out %s exists and is not a detector descriptor's envelope, and detector sign replaces nothing else", out)
	if !info.Mode().IsRegular() {
		return nil, notOne
	}
	raw, err := ondisk.ReadRegularOf(out, detector.MaxDescriptorFileBytes, info)
	if errors.Is(err, ondisk.ErrTooLarge) {
		return nil, notOne
	}
	if err != nil {
		return nil, fmt.Errorf("--out %s: %w", out, err)
	}
	if env, err := policykey.ParseEnvelope(raw, detector.MaxDescriptorFileBytes); err != nil || env.PayloadType != detector.DescriptorPayloadType {
		return nil, notOne
	}
	return info, nil
}
