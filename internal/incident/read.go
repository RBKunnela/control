package incident

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// typeOrder is the order a package holds its record types in.
var typeOrder = []string{typeHeader, typeInput, typeGroup, typeFinding, typeReview, typeEvent, typeCoverageGap, typeStop,
	typeCovered, typeLift, typeCheckpoint, typeRequirement, typeTrailer}

// Read reads a package as Export writes it: at most MaxBytes and MaxRecords
// lines, each one object read strictly, a member twice or one its type does
// not have refused, the header of Kind first, the record types in their
// order, the trailer last counting them. A header of another kind or
// version is ErrVersion. It refuses, as ErrPackage, a package whose inputs
// do not each carry one state with what that state needs, that does not
// state the reaction attempts and the notification delivery missing, with
// a record from an input it does not name or names missing, or with a
// checkpoint stated verified.
func Read(raw []byte) (*Package, error) {
	if len(raw) > MaxBytes || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, fmt.Errorf("%w: empty, past %d bytes, or not ending in a newline", ErrPackage, MaxBytes)
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) > MaxRecords {
		return nil, fmt.Errorf("%w: %d lines, bound %d", ErrPackage, len(lines), MaxRecords)
	}
	p := &Package{}
	trailer, err := p.readLines(lines)
	if err != nil {
		return nil, err
	}
	if trailer == nil || trailer.Counts != p.counts() {
		return nil, fmt.Errorf("%w: no trailer, or one that does not count the records: the package was cut or altered", ErrPackage)
	}
	if err := p.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPackage, err)
	}
	return p, nil
}

// readLines takes every line into p in the order of the record types and
// returns the trailer, nil if there is none.
func (p *Package) readLines(lines []string) (*Trailer, error) {
	at := 0
	var trailer *Trailer
	for i, line := range lines {
		t, err := lineType(i, []byte(line))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		next := slices.Index(typeOrder, t)
		if next < at || trailer != nil || (i == 0) != (t == typeHeader) {
			return nil, fmt.Errorf("%w: line %d: a %s record out of order", ErrPackage, i+1, strconv.QuoteToASCII(t))
		}
		at = next
		if t == typeTrailer {
			trailer = &Trailer{}
			err = decode([]byte(line), trailer)
		} else {
			err = p.take(t, []byte(line))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrPackage, i+1, err)
		}
	}
	return trailer, nil
}

// lineType is the type member of line, which must be a strict object; the
// first line's kind must be Kind.
func lineType(i int, line []byte) (string, error) {
	if err := strictObject(line); err != nil {
		return "", fmt.Errorf("%w: %w", ErrPackage, err)
	}
	// A map keeps member names as written; a struct would take "Kind" for kind.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(line, &members); err != nil {
		return "", fmt.Errorf("%w: not a record", ErrPackage)
	}
	typ, kind := "", ""
	for name, out := range map[string]*string{"type": &typ, "kind": &kind} {
		if raw, ok := members[name]; ok {
			if err := json.Unmarshal(raw, out); err != nil {
				return "", fmt.Errorf("%w: not a record", ErrPackage)
			}
		}
	}
	if i == 0 && typ == typeHeader && kind != Kind {
		return "", fmt.Errorf("%w: kind %s, want %s", ErrVersion, strconv.QuoteToASCII(kind), Kind)
	}
	if !slices.Contains(typeOrder, typ) {
		return "", fmt.Errorf("%w: record type %s is not one this build reads", ErrPackage, strconv.QuoteToASCII(typ))
	}
	return typ, nil
}

// decode reads line into v, refusing a member v does not have.
func decode(line []byte, v any) error {
	if err := readObject(line, true); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New(strings.SplitN(err.Error(), "\n", 2)[0])
	}
	return nil
}

func into[T any](line []byte, list *[]T) error {
	var v T
	if err := decode(line, &v); err != nil {
		return err
	}
	*list = append(*list, v)
	return nil
}

func (p *Package) take(t string, line []byte) error {
	switch t {
	case typeHeader:
		return decode(line, &p.Header)
	case typeInput:
		return into(line, &p.Inputs)
	case typeGroup:
		return into(line, &p.Groups)
	case typeFinding:
		return into(line, &p.Findings)
	case typeReview:
		return into(line, &p.Reviews)
	case typeEvent:
		return into(line, &p.Events)
	case typeCoverageGap:
		return into(line, &p.CoverageGaps)
	case typeStop:
		return into(line, &p.Stops)
	case typeCovered:
		return into(line, &p.Covered)
	case typeLift:
		return into(line, &p.Lifts)
	case typeCheckpoint:
		return into(line, &p.Checkpoints)
	}
	return into(line, &p.Requirements)
}

// check holds what the records say to what the format allows them to say.
func (p *Package) check() error {
	if p.Header.TenantID == "" || p.Header.ProjectID == "" {
		return errors.New("the header names no tenant or project")
	}
	if err := p.Header.Scope.check(); err != nil {
		return err
	}
	usable, err := p.inputStates()
	if err != nil {
		return err
	}
	for _, from := range p.froms() {
		if !usable[from] {
			return fmt.Errorf("a record is from input %s, which the package does not name or names missing", strconv.QuoteToASCII(from))
		}
	}
	for _, c := range p.Checkpoints {
		if c.Verification != NotVerified {
			return errors.New("a checkpoint is not stated " + NotVerified)
		}
	}
	return nil
}

// inputStates are the inputs the package names, each true unless stated
// missing. Each must be named once and carry one state with what it needs,
// and the reaction attempts and the notification delivery must be missing.
func (p *Package) inputStates() (map[string]bool, error) {
	usable := map[string]bool{}
	states := map[string]string{}
	for _, in := range p.Inputs {
		if _, twice := states[in.ID]; twice || in.ID == "" || !in.holds() {
			return nil, fmt.Errorf("input %s is named twice or does not carry one state with what it needs", strconv.QuoteToASCII(in.ID))
		}
		states[in.ID] = in.State
		usable[in.ID] = in.State != StateMissing
	}
	for _, never := range []string{InputReactionAttempts, InputNotification} {
		if states[never] != StateMissing {
			return nil, fmt.Errorf("input %s is not stated missing, and no file holds it", never)
		}
	}
	return usable, nil
}

// holds reports whether the input carries one state and what it needs: a
// gapped one its gaps, a missing one why, a complete one neither.
func (in InputRecord) holds() bool {
	switch in.State {
	case StateComplete:
		return len(in.Gaps) == 0 && in.Why == ""
	case StateGapped:
		return len(in.Gaps) > 0 && in.Why == ""
	case StateMissing:
		return len(in.Gaps) == 0 && in.Why != ""
	}
	return false
}

func (p *Package) froms() []string {
	var out []string
	for _, f := range p.Findings {
		out = append(out, f.From)
	}
	for _, r := range p.Reviews {
		out = append(out, r.From)
	}
	for _, e := range p.Events {
		out = append(out, e.From)
	}
	for _, c := range p.CoverageGaps {
		out = append(out, c.From)
	}
	for _, s := range p.Stops {
		out = append(out, s.From)
	}
	for _, c := range p.Covered {
		out = append(out, c.From)
	}
	for _, l := range p.Lifts {
		out = append(out, l.From)
	}
	for _, c := range p.Checkpoints {
		out = append(out, c.From)
	}
	for _, r := range p.Requirements {
		for _, ref := range r.Records {
			out = append(out, ref.From)
		}
	}
	return out
}

// strictObject refuses what encoding/json reads past: anything but one
// object, a member twice in one object, a null, and bytes that are not UTF-8
// or an unpaired surrogate escape, which it would read as U+FFFD.
func strictObject(b []byte) error {
	return readObject(b, false)
}

// readObject is strictObject, also refusing with names a member name
// lowerName does not accept.
func readObject(b []byte, names bool) error {
	if !utf8.Valid(b) {
		return errors.New("not UTF-8")
	}
	if unpairedSurrogate(b) {
		return errors.New("an unpaired surrogate escape")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	r := objectReader{names: names}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !r.started || len(r.stack) > 0 {
				return errors.New("not one whole JSON value")
			}
			return nil
		}
		if err != nil {
			return errors.New("not JSON")
		}
		if err := r.take(tok); err != nil {
			return err
		}
	}
}

// objectReader follows the tokens of one JSON object: the objects and
// arrays open around the next token, and the members each object has.
type objectReader struct {
	stack   []*jsonFrame
	started bool
	names   bool
}

// jsonFrame is an open object, with its members and whether its next token
// is a member's name, or an open array, with no members.
type jsonFrame struct {
	keys    map[string]bool
	wantKey bool
}

func (r *objectReader) take(tok json.Token) error {
	if !r.started {
		if tok != json.Delim('{') {
			return errors.New("not an object")
		}
		r.started = true
	} else if len(r.stack) == 0 {
		return errors.New("a value after the object")
	}
	if n := len(r.stack); n > 0 && r.stack[n-1].keys != nil {
		top := r.stack[n-1]
		if key, ok := tok.(string); ok && top.wantKey {
			if top.keys[key] {
				return errors.New("a member twice in one object")
			}
			if r.names && !lowerName(key) {
				return fmt.Errorf("the member %s is not one this format spells", strconv.QuoteToASCII(key))
			}
			top.keys[key], top.wantKey = true, false
			return nil
		}
		top.wantKey = true
	}
	return r.nest(tok)
}

func (r *objectReader) nest(tok json.Token) error {
	switch tok {
	case json.Delim('{'):
		r.stack = append(r.stack, &jsonFrame{keys: map[string]bool{}, wantKey: true})
	case json.Delim('['):
		r.stack = append(r.stack, &jsonFrame{})
	case json.Delim('}'), json.Delim(']'):
		r.stack = r.stack[:len(r.stack)-1]
	case nil:
		return errors.New("a null")
	}
	return nil
}

// unpairedSurrogate reports whether b escapes a UTF-16 surrogate other than
// a high one followed at once by an escaped low one.
func unpairedSurrogate(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		unit, ok := escapedUnit(b[i:])
		if !ok {
			i++ // a two-character escape, \\ among them
			continue
		}
		i += 5
		switch {
		case unit < 0xd800 || unit > 0xdfff:
		case unit > 0xdbff:
			return true
		default:
			low, ok := escapedUnit(b[i+1:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		}
	}
	return false
}

// escapedUnit is the code unit of a \uXXXX escape at the start of b.
func escapedUnit(b []byte) (rune, bool) {
	var unit [2]byte
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	if _, err := hex.Decode(unit[:], b[2:6]); err != nil {
		return 0, false
	}
	return rune(unit[0])<<8 | rune(unit[1]), true
}
