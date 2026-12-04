package proclog

import (
	"strconv"
	"strings"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// field is one value a process is read from.
type field int

const (
	fieldTime field = iota
	fieldPID
	fieldPPID
	fieldExecutable
	fieldUser
	fieldCount
)

var fieldNames = [fieldCount]string{"time", "pid", "ppid", "executable", "user"}

func (f field) String() string { return fieldNames[f] }

type fieldMember struct {
	field field
	name  string
}

// fieldMembers lists the member each field is mapped to, "" for none, in
// field order.
func fieldMembers(f *observev1.ProcessFields) []fieldMember {
	return []fieldMember{
		{fieldTime, f.GetTime()},
		{fieldPID, f.GetPid()},
		{fieldPPID, f.GetPpid()},
		{fieldExecutable, f.GetExecutable()},
		{fieldUser, f.GetUser()},
	}
}

// valueKind is what a mapped member's JSON value is.
type valueKind int

const (
	kindAbsent valueKind = iota
	kindNull
	kindString
	kindNumber
	kindOther
)

// value is a mapped member's value: a string decoded, a number as written,
// and no text for any other kind.
type value struct {
	kind valueKind
	text string
}

// unset reports a value that says nothing: absent, null, empty, or a dash.
func (v value) unset() bool {
	return v.kind == kindAbsent || v.kind == kindNull || (v.kind == kindString && (v.text == "" || v.text == "-"))
}

// unsigned reads a count written as a JSON number or a decimal string, and
// reports false for any other value: a sign, a fraction or an exponent among
// them, and the empty text of every other kind.
func (v value) unsigned() (uint64, bool) {
	n, err := strconv.ParseUint(v.text, 10, 64)
	return n, err == nil
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
