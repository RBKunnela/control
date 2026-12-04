package evidence

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"unicode"
	"unicode/utf8"
)

// bidiControls are the bidirectional controls the writer escapes, spelled out
// rather than read from the toolchain's tables.
var bidiControls = []rune{0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069}

// TestTheEscapeSetOverEveryRune: the writer escapes exactly DEL and the C1
// controls, the line and paragraph separators and the twelve bidirectional
// controls, spelled out here rather than read from the rule, and leaves every
// other valid rune as it is.
func TestTheEscapeSetOverEveryRune(t *testing.T) {
	set := map[rune]bool{}
	for _, r := range append([]rune{0x2028, 0x2029}, bidiControls...) {
		set[r] = true
	}
	for r := rune(0x7f); r <= 0x9f; r++ {
		set[r] = true
	}
	var b []byte
	wrong := 0
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		b = utf8.AppendRune(b[:0], r)
		want := b
		if set[r] {
			want = fmt.Appendf(nil, `\u%04x`, r)
		}
		var got bytes.Buffer
		escapeLine(&got, b)
		if !bytes.Equal(got.Bytes(), want) {
			t.Errorf("%U escapes as %q, want %q", r, got.Bytes(), want)
			if wrong++; wrong == 20 {
				t.Fatal("stopping after 20 runes")
			}
		}
	}
}

// TestTheToolchainsBidiControlsAreTheOnesTheWriterEscapes: the escape set
// reads unicode.Bidi_Control, so a toolchain whose table differs would write
// lines, and refuse lines, another build reads otherwise.
func TestTheToolchainsBidiControlsAreTheOnesTheWriterEscapes(t *testing.T) {
	var got []rune
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if unicode.Is(unicode.Bidi_Control, r) {
			got = append(got, r)
		}
	}
	if !slices.Equal(got, bidiControls) {
		t.Errorf("this toolchain's unicode.Bidi_Control is %U, the escape set names %U", got, bidiControls)
	}
}
