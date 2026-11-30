package pause

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/pkg/contract"
)

// SchemaVersion is the version of the unsigned pause file this build reads
// and writes, which names the tenant and project it pauses in. Versions
// carryVersion and subsetVersion name neither, and subsetVersion names no
// run, agent or principal either: a plane refuses both, and only Init and
// Merge read them, through ReadUnsignedV2, to carry their entries into
// SchemaVersion. The numbers are not the signed file's.
const (
	SchemaVersion = "5"
	carryVersion  = "2"
	subsetVersion = "1"
)

// The bounds of one document. A file past any of them is refused whole.
// MaxEntries entries with every field at its bound and escaped at twice its
// length, as Marshal renders them, fit in MaxFileBytes, so a file the writer
// keeps meets the entry bound before the byte bound.
const (
	MaxFileBytes   = 160 << 10
	MaxEntries     = 64
	MaxIDBytes     = 64
	MaxNameBytes   = 256
	MaxReasonBytes = 512
)

// Entry is one pause. CreatedAt and Reason are for the operator and decide
// nothing.
type Entry struct {
	ID        string
	Scope     Scope
	CreatedAt time.Time
	Reason    string
}

// Document is the entries of a pause file.
type Document struct {
	Entries []Entry
}

// Tenancy is the tenant and project an unsigned pause file pauses in: the
// tenant_id and project_id of the plane that takes it.
type Tenancy struct {
	Tenant, Project string
}

// Check refuses a tenant or a project that is empty, past MaxNameBytes or
// outside the identifier rule, as a signed header's.
func (t Tenancy) Check() error {
	if err := checkName("tenant", t.Tenant, MaxNameBytes); err != nil {
		return malformed("%v", err)
	}
	if err := checkName("project", t.Project, MaxNameBytes); err != nil {
		return malformed("%v", err)
	}
	return nil
}

// Unsigned is a whole unsigned pause file: the tenant and project it pauses
// in and its entries.
type Unsigned struct {
	Tenancy
	Document
}

// Parse reads an unsigned pause file of SchemaVersion strictly. It refuses,
// with ErrTooLarge, a document over MaxFileBytes; with ErrSigned, a signed
// file; with ErrVersion, any other schema version, a carryVersion or
// subsetVersion file naming the command that carries it; and with
// ErrMalformed, anything else it cannot read exactly: text that is not UTF-8
// or not one JSON object, an unknown, repeated or missing member, a value of
// the wrong type, out of its bound or its set, a tenant or project
// Tenancy.Check refuses, more than MaxEntries entries, and two entries under
// one id.
func Parse(raw []byte) (Unsigned, error) {
	u, version, err := parseAny(raw)
	switch {
	case err != nil:
		return Unsigned{}, err
	case version != SchemaVersion:
		return Unsigned{}, fmt.Errorf("%w: %q names no tenant or project, and this build reads %q: rewrite it with %s pause init --tenant <t> --project <p> <file>, which keeps its entries",
			ErrVersion, version, SchemaVersion, brand.CLI)
	}
	return u, nil
}

// ReadUnsignedV2 reads raw as an unsigned pause file of version 2 or 1,
// which names no tenant or project, with every check Parse makes but the
// version, and returns the version it read. A plane refuses both versions;
// what this reads is for a caller that carries the entries into
// SchemaVersion, as Init and Merge do. A SchemaVersion file is refused with
// ErrVersion, its version returned: it is read with Parse.
func ReadUnsignedV2(raw []byte) (Document, string, error) {
	u, version, err := parseAny(raw)
	switch {
	case err != nil:
		return Document{}, "", err
	case version == SchemaVersion:
		return Document{}, version, fmt.Errorf("%w: %q names its tenant and project and is read with Parse", ErrVersion, version)
	}
	return u.Document, version, nil
}

// parseAny is Parse that also reads a carryVersion or subsetVersion file,
// whose Tenancy is empty, and returns the version it read.
func parseAny(raw []byte) (Unsigned, string, error) {
	if len(raw) > MaxFileBytes {
		return Unsigned{}, "", fmt.Errorf("%w: %d bytes, the bound is %d", ErrTooLarge, len(raw), MaxFileBytes)
	}
	if !utf8.Valid(raw) {
		return Unsigned{}, "", malformed("the text is not UTF-8")
	}
	top, err := members(raw, true)
	if err != nil {
		return Unsigned{}, "", malformed("%v", err)
	}
	if _, signed := top["payloadType"]; signed {
		return Unsigned{}, "", fmt.Errorf("%w: it is read as a signed file", ErrSigned)
	}
	version, err := member(top, "schema_version", str)
	if err != nil {
		return Unsigned{}, "", malformed("%v", err)
	}
	t, err := readHead(top, version)
	if err != nil {
		return Unsigned{}, "", err
	}
	doc, err := readEntries(top, version)
	if err != nil {
		return Unsigned{}, "", err
	}
	return Unsigned{Tenancy: t, Document: doc}, version, nil
}

// readHead checks the members a file of version may hold and reads its
// tenancy, which only a SchemaVersion file names.
func readHead(top map[string]json.RawMessage, version string) (Tenancy, error) {
	switch version {
	case SchemaVersion:
		if err := only(top, "schema_version", "tenant", "project", "entries"); err != nil {
			return Tenancy{}, malformed("%v", err)
		}
		return readTenancy(top)
	case carryVersion, subsetVersion:
		if err := only(top, "schema_version", "entries"); err != nil {
			return Tenancy{}, malformed("%v", err)
		}
		return Tenancy{}, nil
	}
	return Tenancy{}, fmt.Errorf("%w: %q, this build reads %q", ErrVersion, bounded(version), SchemaVersion)
}

// readEntries reads and checks the entries of a file of version.
func readEntries(top map[string]json.RawMessage, version string) (Document, error) {
	list, err := member(top, "entries", array)
	if err != nil {
		return Document{}, malformed("%v", err)
	}
	if len(list) > MaxEntries {
		return Document{}, malformed("%d entries, the bound is %d", len(list), MaxEntries)
	}
	doc, err := parseEntries(list, version)
	if err != nil {
		return Document{}, err
	}
	if err := doc.Check(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

// readTenancy reads the tenant and project members of a SchemaVersion file.
func readTenancy(top map[string]json.RawMessage) (Tenancy, error) {
	var t Tenancy
	var err error
	if t.Tenant, err = member(top, "tenant", str); err != nil {
		return Tenancy{}, malformed("%v", err)
	}
	if t.Project, err = member(top, "project", str); err != nil {
		return Tenancy{}, malformed("%v", err)
	}
	return t, t.Check()
}

// parseEntries reads the entries of a file of version, refusing a scope a
// subsetVersion file cannot name.
func parseEntries(list []json.RawMessage, version string) (Document, error) {
	doc := Document{Entries: make([]Entry, 0, len(list))}
	for i, raw := range list {
		e, err := parseEntry(raw)
		if err != nil {
			return Document{}, malformed("entries.%d: %v", i, err)
		}
		if version == subsetVersion && !inSubset(e.Scope) {
			return Document{}, malformed("entries.%d: a version %s file names no run, agent or principal", i, subsetVersion)
		}
		doc.Entries = append(doc.Entries, e)
	}
	return doc, nil
}

func parseEntry(raw json.RawMessage) (Entry, error) {
	m, err := members(raw, false)
	if err != nil {
		return Entry{}, err
	}
	if err := only(m, "id", "scope", "created_at", "reason"); err != nil {
		return Entry{}, err
	}
	var e Entry
	if e.ID, err = member(m, "id", str); err != nil {
		return Entry{}, err
	}
	if e.Reason, err = member(m, "reason", str); err != nil {
		return Entry{}, err
	}
	created, err := member(m, "created_at", str)
	if err != nil {
		return Entry{}, err
	}
	if e.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return Entry{}, fmt.Errorf("created_at: not an RFC 3339 time")
	}
	scope, err := member(m, "scope", object)
	if err != nil {
		return Entry{}, err
	}
	if e.Scope, err = parseScope(scope); err != nil {
		return Entry{}, fmt.Errorf("scope: %w", err)
	}
	return e, nil
}

// parseScope reads a scope's members. A member that is present is never
// empty: an empty one would read as absent and slip past Scope.Check.
func parseScope(m map[string]json.RawMessage) (Scope, error) {
	if err := only(m, "kind", "provider", "action", "name", "id"); err != nil {
		return Scope{}, err
	}
	kind, err := member(m, "kind", str)
	if err != nil {
		return Scope{}, err
	}
	s := Scope{Kind: ScopeKind(kind)}
	for _, f := range []struct {
		name string
		to   *string
	}{{"provider", &s.Provider}, {"action", &s.Action}, {"name", &s.Name}, {"id", &s.ID}} {
		if _, set := m[f.name]; !set {
			continue
		}
		if *f.to, err = member(m, f.name, str); err != nil {
			return Scope{}, err
		}
		if *f.to == "" {
			return Scope{}, fmt.Errorf("%s: empty; leave the member out instead", f.name)
		}
	}
	return s, nil
}

// inSubset reports whether s is a scope a version 1 file could name.
func inSubset(s Scope) bool {
	return s.ID == "" && (s.Kind == ScopeGlobal || s.Kind == ScopeProvider || s.Kind == ScopeAction)
}

// Check refuses a document Parse would refuse for its values: more than
// MaxEntries entries, an entry that breaks its own rules, and two entries
// under one id. The writer checks every document it writes with it.
func (d Document) Check() error {
	if len(d.Entries) > MaxEntries {
		return malformed("%d entries, the bound is %d", len(d.Entries), MaxEntries)
	}
	seen := make(map[string]bool, len(d.Entries))
	for i, e := range d.Entries {
		if err := e.Check(); err != nil {
			return malformed("entries.%d: %v", i, err)
		}
		if seen[e.ID] {
			return malformed("entries.%d: the id %q is taken by an earlier entry", i, e.ID)
		}
		seen[e.ID] = true
	}
	return nil
}

// Check refuses an entry with no id or one out of its bound or its
// character set, a zero creation time, a reason past MaxReasonBytes or
// holding a control or format character, and a scope Scope.Check refuses.
func (e Entry) Check() error {
	if err := checkName("id", e.ID, MaxIDBytes); err != nil {
		return err
	}
	if e.CreatedAt.IsZero() {
		return fmt.Errorf("created_at: the zero time")
	}
	if len(e.Reason) > MaxReasonBytes {
		return fmt.Errorf("reason: %d bytes, the bound is %d", len(e.Reason), MaxReasonBytes)
	}
	if !utf8.ValidString(e.Reason) {
		return fmt.Errorf("reason: not UTF-8")
	}
	for i, r := range e.Reason {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return fmt.Errorf("reason: a control or format character U+%04X at byte %d", r, i)
		}
	}
	return e.Scope.Check()
}

// checkName refuses an empty value, one over limit bytes, and one the
// contract refuses as an identifier. The value is never repeated: it is the
// operator's, and the refusal may be printed where it should not be.
func checkName(member, value string, limit int) error {
	switch {
	case value == "":
		return fmt.Errorf("%s: empty", member)
	case len(value) > limit:
		return fmt.Errorf("%s: %d bytes, the bound is %d", member, len(value), limit)
	}
	if err := contract.CheckIdentifier(value); err != nil {
		return fmt.Errorf("%s: %w", member, err)
	}
	return nil
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// wire is the document as the file spells it.
type wire struct {
	SchemaVersion string      `json:"schema_version"`
	Tenant        string      `json:"tenant"`
	Project       string      `json:"project"`
	Entries       []wireEntry `json:"entries"`
}

type wireEntry struct {
	ID        string    `json:"id"`
	Scope     wireScope `json:"scope"`
	CreatedAt string    `json:"created_at"`
	Reason    string    `json:"reason"`
}

type wireScope struct {
	Kind     ScopeKind `json:"kind"`
	Provider string    `json:"provider,omitempty"`
	Action   string    `json:"action,omitempty"`
	Name     string    `json:"name,omitempty"`
	ID       string    `json:"id,omitempty"`
}

// Marshal renders u as the file holds it, or refuses a tenancy or a document
// Check refuses, or one whose rendering Parse would not read back as u.
func Marshal(u Unsigned) ([]byte, error) {
	if err := u.Tenancy.Check(); err != nil {
		return nil, err
	}
	if err := u.Document.Check(); err != nil {
		return nil, err
	}
	w := wire{SchemaVersion: SchemaVersion, Tenant: u.Tenant, Project: u.Project, Entries: make([]wireEntry, 0, len(u.Entries))}
	for _, e := range u.Entries {
		w.Entries = append(w.Entries, wireEntry{
			ID: e.ID, CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339Nano), Reason: e.Reason,
			Scope: wireScope{Kind: e.Scope.Kind, Provider: e.Scope.Provider, Action: e.Scope.Action, Name: e.Scope.Name, ID: e.Scope.ID},
		})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(w); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	back, err := Parse(out)
	if err != nil {
		return nil, err
	}
	if back.Tenancy != u.Tenancy || !slices.EqualFunc(back.Entries, u.Entries, sameEntry) {
		return nil, malformed("the rendering does not read back as the document")
	}
	return out, nil
}

func sameEntry(a, b Entry) bool {
	return a.ID == b.ID && a.Scope == b.Scope && a.Reason == b.Reason && a.CreatedAt.Equal(b.CreatedAt)
}
