package findinglog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// SchemaVersion10 is the version of every record this build writes. It holds
// every member of SchemaVersion01 to SchemaVersion04, so a 1.0 record may
// carry any of them; the log header stays SchemaVersion02.
const SchemaVersion10 = "1.0"

// minors1 is the table of 1.N record versions this build reads. A later
// minor may add members, so a line of one is a version this build does not
// read, never one read under 1.0's meaning.
var minors1 = map[string]bool{"0": true}

// NewerMinor reports a record version of major 1 whose minor this build's
// table does not hold: a version a later release writes.
func NewerMinor(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	return ok && major == "1" && versionNumber(minor) && !minors1[minor]
}

// otherMajor reports a well-formed record version of a major this build does
// not read. Its digits alone may be repeated in a refusal.
func otherMajor(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	return ok && versionNumber(major) && versionNumber(minor) && major != "0" && major != "1"
}

// versionNumber reports a decimal number without a sign or a leading zero.
func versionNumber(s string) bool {
	if s == "" || len(s) > 9 || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// unreadVersion is a line naming a record version this build does not read:
// a later minor of major 1, which a reader that tolerates it skips, or
// another major, which every reader refuses. It is never damage.
type unreadVersion struct {
	version string
	// record is a later minor's record, with what this build cannot name
	// left out; nil for another major.
	record *findingv1.Record
}

// refusesLater reports whether err is a line of a later minor whose record is
// of another tenant or project than b; a nil b refuses none.
func (b *binding) refusesLater(err error) bool {
	var u unreadVersion
	return b != nil && errors.As(err, &u) && u.record != nil && b.refuses(u.record)
}

func (u unreadVersion) Error() string {
	if NewerMinor(u.version) {
		return fmt.Sprintf("record version %s is a later minor than this build reads", strconv.Quote(u.version))
	}
	return fmt.Sprintf("record version %s is of a major this build does not read", strconv.Quote(u.version))
}

// unreadVersionOf judges a line of a log of kind k that did not decode as
// one a later release wrote. Either kind passes every check of the writer's
// form but the one on member names this build cannot name, and names its
// version as schemaVersion alone. A later minor of major 1 is besides, with
// the members this build cannot name left out, a record 1.0's rules and k
// hold valid, which a record kind this build does not know never is; a line
// of another major needs no more. ok is false for every other line, which
// stays damage: a line that only names such a version could otherwise hide
// any damage behind it.
func unreadVersionOf(k logKind, line []byte) (unreadVersion, bool) {
	body := bytes.TrimSuffix(line, []byte("\n"))
	if len(body) > MaxLineBytes || checkForm(body, true) != nil || checkObjectTree(body) != nil {
		return unreadVersion{}, false
	}
	version, ok := outerVersion(body)
	switch {
	case !ok:
		return unreadVersion{}, false
	case otherMajor(version):
		return unreadVersion{version: version}, true
	case !NewerMinor(version):
		return unreadVersion{}, false
	}
	r := &findingv1.Record{}
	if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, r) != nil || checkSpelledSet(body, r.ProtoReflect()) != nil {
		return unreadVersion{}, false
	}
	if checkRecordIn(k, at10(r)) != nil {
		return unreadVersion{}, false
	}
	return unreadVersion{version: version, record: r}, true
}

// at10 is a copy of r with its record's version set to SchemaVersion10; a
// header keeps its own, which no record version changes.
func at10(r *findingv1.Record) *findingv1.Record {
	c := proto.CloneOf(r)
	switch {
	case c.GetFindingRecord() != nil:
		c.GetFindingRecord().SchemaVersion = SchemaVersion10
	case c.GetSuperviseReport() != nil:
		c.GetSuperviseReport().SchemaVersion = SchemaVersion10
	case c.GetImportReport() != nil:
		c.GetImportReport().SchemaVersion = SchemaVersion10
	}
	return c
}

// outerVersion reads the schemaVersion string of the object body's one
// member holds.
func outerVersion(body []byte) (version string, ok bool) {
	var outer map[string]map[string]json.RawMessage
	if json.Unmarshal(body, &outer) != nil || len(outer) != 1 {
		return "", false
	}
	for _, inner := range outer {
		raw, found := inner["schemaVersion"]
		if !found || json.Unmarshal(raw, &version) != nil {
			return "", false
		}
	}
	return version, true
}

// checkObjectTree refuses b unless it is one JSON object of one member,
// holding no null and no object that carries a member name twice:
// encoding/json keeps the last of two and protojson skips a member it cannot
// name, so neither sees a second one there.
func checkObjectTree(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var w objectWalk
	for {
		tok, err := dec.Token()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		case tok == nil:
			return errNull
		}
		if err := w.token(tok); err != nil {
			return err
		}
	}
}

// objectWalk is checkObjectTree's place in its tokens: the objects and
// arrays open, and how many values stood outside them.
type objectWalk struct {
	open   []*openValue
	values int
}

// openValue is an object or an array open at the walk; key says an object's
// next token is a member name, names holds those it carried.
type openValue struct {
	object, key bool
	names       map[string]bool
}

func (w *objectWalk) token(tok json.Token) error {
	var top *openValue
	if len(w.open) > 0 {
		top = w.open[len(w.open)-1]
	}
	switch {
	case tok == json.Delim('}') || tok == json.Delim(']'):
		w.open = w.open[:len(w.open)-1]
		w.valueDone()
		return nil
	case top != nil && top.object && top.key:
		return w.name(top, tok)
	case top == nil:
		if w.values++; w.values > 1 || tok != json.Delim('{') {
			return errors.New("not one JSON object")
		}
	}
	switch tok {
	case json.Delim('{'):
		w.open = append(w.open, &openValue{object: true, key: true, names: map[string]bool{}})
	case json.Delim('['):
		w.open = append(w.open, &openValue{})
	default:
		w.valueDone()
	}
	return nil
}

// valueDone ends a value; in an object, a member name comes next.
func (w *objectWalk) valueDone() {
	if len(w.open) > 0 && w.open[len(w.open)-1].object {
		w.open[len(w.open)-1].key = true
	}
}

// name takes a member name of the object top, refusing one it carried and
// a second member of the outermost object.
func (w *objectWalk) name(top *openValue, tok json.Token) error {
	name, _ := tok.(string)
	if top.names[name] || (len(w.open) == 1 && len(top.names) > 0) {
		return errors.New("a member carried twice, or a second record")
	}
	top.names[name], top.key = true, false
	return nil
}
