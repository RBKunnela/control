package checkpointfile_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
)

func anchorPlane(id string, seq uint64, lines ...[]byte) checkpointfile.AnchorPlane {
	return checkpointfile.AnchorPlane{Plane: id, Tenant: "acme", Project: "orders", Sequence: seq, Envelopes: lines}
}

func writeAnchor(t *testing.T, planes ...checkpointfile.AnchorPlane) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := checkpointfile.WriteAnchor(&buf, planes); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestAnAnchorIsWrittenInItsOneSpellingAndReadsBack: members in their
// order, envelopes byte for byte, the prune mark only where there is one.
func TestAnAnchorIsWrittenInItsOneSpellingAndReadsBack(t *testing.T) {
	lines := signedLines(t, 2)
	b := anchorPlane("plane-b", 2, lines[1])
	b.PrunedThrough, b.HasPruneMark = 0, true
	raw := writeAnchor(t, anchorPlane("plane-a", 1, lines[0], lines[1]), b)
	want := `{"format":"` + brand.OTelNamespace + `.checkpoint-anchor","version":"1.0","planes":[` +
		`{"plane_id":"plane-a","tenant_id":"acme","project_id":"orders","sequence":1,"envelopes":[` + string(lines[0]) + `,` + string(lines[1]) + `]},` +
		`{"plane_id":"plane-b","tenant_id":"acme","project_id":"orders","sequence":2,"envelopes":[` + string(lines[1]) + `],"pruned_through":0}]}` + "\n"
	if string(raw) != want {
		t.Fatalf("wrote\n%s\nwant\n%s", raw, want)
	}
	a, err := checkpointfile.ReadAnchor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Planes) != 2 || a.Planes[0].Plane != "plane-a" || a.Planes[0].Sequence != 1 || a.Planes[0].HasPruneMark ||
		a.Planes[1].Plane != "plane-b" || !a.Planes[1].HasPruneMark || a.Planes[1].Tenant != "acme" || a.Planes[1].Project != "orders" {
		t.Fatalf("read %+v", a.Planes)
	}
	readsBack(t, a.Planes[0].Envelopes, lines)
}

// TestAnAnchorWriterRefusesWhatItsReaderWould: each refused, and the bound
// it is past taken at its value.
func TestAnAnchorWriterRefusesWhatItsReaderWould(t *testing.T) {
	line := signedLines(t, 1)[0]
	many := func(n int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = line
		}
		return out
	}
	planes := func(n int) []checkpointfile.AnchorPlane {
		out := make([]checkpointfile.AnchorPlane, n)
		for i := range out {
			out[i] = anchorPlane(fmt.Sprintf("plane-%03d", i), 1, line)
		}
		return out
	}
	accepted := map[string][]checkpointfile.AnchorPlane{
		"planes at the bound":    planes(checkpointfile.MaxAnchorPlanes),
		"envelopes at the bound": {anchorPlane("plane-a", 1, many(checkpointfile.MaxAnchorEnvelopes)...)},
	}
	for name, ps := range accepted {
		if err := checkpointfile.WriteAnchor(&bytes.Buffer{}, ps); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := map[string][]checkpointfile.AnchorPlane{
		"no plane":            nil,
		"planes past":         planes(checkpointfile.MaxAnchorPlanes + 1),
		"envelopes past":      {anchorPlane("plane-a", 1, many(checkpointfile.MaxAnchorEnvelopes+1)...)},
		"no envelope":         {anchorPlane("plane-a", 1)},
		"sequence 0":          {anchorPlane("plane-a", 0, line)},
		"planes out of order": {anchorPlane("plane-b", 1, line), anchorPlane("plane-a", 1, line)},
		"a plane twice":       {anchorPlane("plane-a", 1, line), anchorPlane("plane-a", 2, line)},
		"not an envelope":     {anchorPlane("plane-a", 1, []byte(`{"payloadType":"x"}`))},
		"not an identifier":   {anchorPlane(" plane-a", 1, line)},
		"a prune mark at its sequence": {func() checkpointfile.AnchorPlane {
			p := anchorPlane("plane-a", 2, line)
			p.PrunedThrough, p.HasPruneMark = 2, true
			return p
		}()},
	}
	for name, ps := range refused {
		var buf bytes.Buffer
		if err := checkpointfile.WriteAnchor(&buf, ps); !errors.Is(err, checkpointfile.ErrAnchor) || buf.Len() != 0 {
			t.Errorf("%s: %v, %d bytes written; want ErrAnchor and nothing", name, err, buf.Len())
		}
	}
}

// TestAnAnchorPastItsByteBoundIsRefused: the writer's document and the
// reader's input, the reader's at its bound, 4 MiB, and one byte past it.
func TestAnAnchorPastItsByteBoundIsRefused(t *testing.T) {
	line := signedLines(t, 1)[0]
	raw := writeAnchor(t, anchorPlane("plane-a", 1, line))
	padded := append(raw, bytes.Repeat([]byte(" "), 4<<20-len(raw))...)
	if _, err := checkpointfile.ReadAnchor(padded); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if _, err := checkpointfile.ReadAnchor(append(padded, ' ')); !errors.Is(err, checkpointfile.ErrAnchor) {
		t.Errorf("a byte past the bound: %v, want ErrAnchor", err)
	}
	skeleton := `{"payloadType":"t","payload":"","signatures":[{"keyid":"k","sig":"AAAA"}]}`
	big := []byte(strings.Replace(skeleton, `"payload":""`, `"payload":"`+strings.Repeat("A", (evidence.MaxLineBytes-len(skeleton))/4*4)+`"`, 1))
	if _, err := checkpointfile.ParseEnvelope(big); err != nil {
		t.Fatal(err)
	}
	var ps []checkpointfile.AnchorPlane
	for i := 0; len(ps)*checkpointfile.MaxAnchorEnvelopes*len(big) <= checkpointfile.MaxAnchorBytes; i++ {
		p := anchorPlane(fmt.Sprintf("plane-%03d", i), 1)
		for range checkpointfile.MaxAnchorEnvelopes {
			p.Envelopes = append(p.Envelopes, big)
		}
		ps = append(ps, p)
	}
	if len(ps) > checkpointfile.MaxAnchorPlanes {
		t.Fatalf("%d planes to pass the byte bound", len(ps))
	}
	err := checkpointfile.WriteAnchor(&bytes.Buffer{}, ps)
	if !errors.Is(err, checkpointfile.ErrAnchor) || !strings.Contains(err.Error(), "past") {
		t.Errorf("a document past the bound: %v, want ErrAnchor naming the bound", err)
	}
}

// anchorDoc builds anchors around one signed envelope line: plane wraps a
// plane's counts and envelopes in its ids, doc a version and planes in the
// top-level members, and good is a valid plane.
type anchorDoc struct{ line, good string }

func newAnchorDoc(t *testing.T) anchorDoc {
	t.Helper()
	d := anchorDoc{line: string(signedLines(t, 1)[0])}
	d.good = d.plane(`"sequence":1,"envelopes":[` + d.line + `]`)
	return d
}

func (anchorDoc) plane(members string) string {
	return `{"plane_id":"plane-a","tenant_id":"acme","project_id":"orders",` + members + `}`
}

func (anchorDoc) doc(version, planes string) string {
	return `{"format":"` + checkpointfile.AnchorFormat + `","version":"` + version + `","planes":[` + planes + `]}`
}

func (d anchorDoc) planes(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Replace(d.good, `"plane-a"`, fmt.Sprintf(`"plane-%03d"`, i), 1)
	}
	return strings.Join(out, ",")
}

func (d anchorDoc) envelopes(n int) string {
	return d.doc("1.0", d.plane(`"sequence":1,"envelopes":[`+strings.Repeat(d.line+",", n-1)+d.line+`]`))
}

// TestAnAnchorReaderReadsEachFormItAllows: a prune mark, members in another
// order with white space, and each bound at its value.
func TestAnAnchorReaderReadsEachFormItAllows(t *testing.T) {
	d := newAnchorDoc(t)
	for name, raw := range map[string]string{
		"the valid anchor":  d.doc("1.0", d.good),
		"with a prune mark": d.doc("1.0", d.plane(`"sequence":4,"envelopes":[`+d.line+`],"pruned_through":3`)),
		"the members in another order, with white space": `{ "planes" : [` + d.good + `] , "version":"1.0",` + "\n" +
			`"format":"` + checkpointfile.AnchorFormat + `"}` + "\n\t ",
		"planes at the bound":             d.doc("1.0", d.planes(checkpointfile.MaxAnchorPlanes)),
		"envelopes at the bound":          d.envelopes(checkpointfile.MaxAnchorEnvelopes),
		"an id holding U+FFFD":            strings.Replace(d.doc("1.0", d.good), `"plane-a"`, "\"plane-\ufffd\"", 1),
		"an id escaping U+FFFD":           strings.Replace(d.doc("1.0", d.good), `"plane-a"`, `"plane-\ufffd"`, 1),
		"an id escaping a surrogate pair": strings.Replace(d.doc("1.0", d.good), `"plane-a"`, `"plane-\ud83d\ude00"`, 1),
		"an id with a backslash before u": strings.Replace(d.doc("1.0", d.good), `"plane-a"`, `"plane-\\ud800"`, 1),
	} {
		if _, err := checkpointfile.ReadAnchor([]byte(raw)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAnAnchorReaderRefusesEachDeparture: one change at a time to a valid
// anchor, each refused, and a version refused by name.
func TestAnAnchorReaderRefusesEachDeparture(t *testing.T) {
	d := newAnchorDoc(t)
	good, line, plane, valid := d.good, d.line, d.plane, d.doc("1.0", d.good)
	for name, raw := range map[string]string{
		"another major":                d.doc("2.0", good),
		"a newer minor":                d.doc("1.1", good),
		"no minor":                     d.doc("1", good),
		"a leading zero":               d.doc("01.0", good),
		"another format":               strings.Replace(valid, checkpointfile.AnchorFormat, checkpointfile.ExportFormat, 1),
		"an unknown member":            strings.Replace(valid, `{"format"`, `{"note":"x","format"`, 1),
		"an unknown plane member":      d.doc("1.0", plane(`"sequence":1,"envelopes":[`+line+`],"note":1`)),
		"a prune mark at its sequence": d.doc("1.0", plane(`"sequence":1,"envelopes":[`+line+`],"pruned_through":1`)),
		"a null member":                strings.Replace(valid, `"version":"1.0"`, `"version":null`, 1),
		"a member twice":               strings.Replace(valid, `{"format"`, `{"version":"1.0","format"`, 1),
		"no planes":                    d.doc("1.0", ""),
		"planes past":                  d.doc("1.0", d.planes(checkpointfile.MaxAnchorPlanes+1)),
		"planes out of order":          d.doc("1.0", strings.Replace(good, "plane-a", "plane-b", 1)+","+good),
		"a plane twice":                d.doc("1.0", good+","+good),
		"no sequence":                  d.doc("1.0", plane(`"envelopes":[`+line+`]`)),
		"sequence 0":                   d.doc("1.0", plane(`"sequence":0,"envelopes":[`+line+`]`)),
		"sequence as a string":         d.doc("1.0", plane(`"sequence":"1","envelopes":[`+line+`]`)),
		"a negative prune mark":        d.doc("1.0", plane(`"sequence":1,"envelopes":[`+line+`],"pruned_through":-1`)),
		"no envelope":                  d.doc("1.0", plane(`"sequence":1,"envelopes":[]`)),
		"envelopes past":               d.envelopes(checkpointfile.MaxAnchorEnvelopes + 1),
		"not an envelope":              d.doc("1.0", plane(`"sequence":1,"envelopes":[{"payloadType":"x"}]`)),
		"not an identifier":            strings.Replace(valid, `"plane_id":"plane-a"`, `"plane_id":" plane-a"`, 1),
		"a plane id not UTF-8":         strings.Replace(valid, `"plane_id":"plane-a"`, "\"plane_id\":\"plane-a\xff\"", 1),
		"a tenant id escaping a lone high surrogate": strings.Replace(valid, `"acme"`, `"acme\ud800"`, 1),
		"a project id escaping a lone low surrogate": strings.Replace(valid, `"orders"`, `"orders\udc00"`, 1),
		"a high surrogate before another escape":     strings.Replace(valid, `"acme"`, `"acme\ud800\u0041"`, 1),
		"a high surrogate before a high surrogate":   strings.Replace(valid, `"acme"`, `"acme\ud800\ud800"`, 1),
		"a high surrogate at the end, escaped":       strings.Replace(valid, `"acme"`, `"\ud83d"`, 1),
		"bytes after":                                valid + "x",
	} {
		if _, err := checkpointfile.ReadAnchor([]byte(raw)); !errors.Is(err, checkpointfile.ErrAnchor) {
			t.Errorf("%s: %v, want ErrAnchor", name, err)
		}
	}
	for v, want := range map[string]string{"2.0": "version 2.0: major 2", "1.1": "version 1.1: a minor"} {
		if _, err := checkpointfile.ReadAnchor([]byte(d.doc(v, good))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("version %s: %v, want it named", v, err)
		}
	}
}
