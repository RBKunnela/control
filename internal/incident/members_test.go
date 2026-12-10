package incident

import (
	"reflect"
	"strings"
	"testing"
)

// TestEveryMemberIsALowerName: the reader refuses any member name lowerName
// does not accept, so every name the types it decodes spell must pass it, and
// names a decoder would match to a field ignoring case must not.
func TestEveryMemberIsALowerName(t *testing.T) {
	// A Package is no JSON object; each of its lists holds one record type.
	var roots []reflect.Type
	for f := range reflect.TypeFor[Package]().Fields() {
		roots = append(roots, f.Type)
	}
	roots = append(roots, reflect.TypeFor[Trailer](), reflect.TypeFor[presetDoc]())
	names, types := memberNames(roots)
	if types < 10 {
		t.Fatalf("walked %d types; the walk reached too little to judge", types)
	}
	for field, name := range names {
		if !lowerName(name) {
			t.Errorf("%s is spelled %q, which the reader refuses", field, name)
		}
	}
	for _, name := range []string{"Verdict", "VERDICT", "Kind", "ſcope", "", "rule-id", "a b"} {
		if lowerName(name) {
			t.Errorf("lowerName(%q) = true", name)
		}
	}
}

// memberNames maps each exported field reachable from roots to the member
// name encoding/json gives it, and counts the struct types walked.
func memberNames(roots []reflect.Type) (map[string]string, int) {
	names := map[string]string{}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(rt reflect.Type) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		for f := range rt.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			names[rt.Name()+"."+f.Name] = name
			walk(f.Type)
		}
	}
	for _, rt := range roots {
		walk(rt)
	}
	return names, len(seen)
}
