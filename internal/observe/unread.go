package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Unread is a line of a record version this build does not read.
type Unread struct {
	Version string
	// Record is, for a later minor of major 1, the line's record with the
	// members this build cannot name left out; nil for another major, whose
	// record this build cannot judge.
	Record *observev1.Record
}

// UnreadLine judges a line UnmarshalLine refused as one a later release
// wrote. Either kind passes every check of the writer's form but the one on
// member names this build cannot name, and names its version as
// schemaVersion alone. A later minor of major 1 is besides, with the members
// this build cannot name left out, a record 1.0's rules hold valid, which a
// record kind this build does not know never is; a line of another major
// needs no more. ok is false for every other line, which is damage: a line
// that only names such a version could otherwise hide any damage behind it.
func UnreadLine(line []byte) (u Unread, ok bool) {
	body := bytes.TrimSuffix(line, []byte("\n"))
	if len(body) > MaxLineBytes || checkLineForm(body, true) != nil || checkObjectTree(body) != nil {
		return Unread{}, false
	}
	version, ok := outerVersion(body)
	switch {
	case !ok:
		return Unread{}, false
	case OtherMajor(version):
		return Unread{Version: version}, true
	case !NewerMinor(version):
		return Unread{}, false
	}
	r := &observev1.Record{}
	if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, r) != nil || checkSpelledSet(body, r.ProtoReflect()) != nil {
		return Unread{}, false
	}
	as10 := proto.CloneOf(r)
	if o := as10.GetObservation(); o != nil {
		o.SchemaVersion = SchemaVersion10
	} else if ir := as10.GetImportReport(); ir != nil {
		ir.SchemaVersion = SchemaVersion10
	}
	if checkRecord(as10) != nil {
		return Unread{}, false
	}
	return Unread{Version: version, Record: r}, true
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
			return errors.New(cause(err))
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
		return fmt.Errorf("member %s carried twice, or a second record", quoted(name, maxIdentifierBytes))
	}
	top.names[name], top.key = true, false
	return nil
}
