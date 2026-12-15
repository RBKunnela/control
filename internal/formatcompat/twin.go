package formatcompat

import (
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// isTwin says whether the refuse- fixture fx is some read- fixture with only
// its planted token changed: for a key, or a form of an unversioned format,
// the read- fixture with text inserted; otherwise the read- fixture with
// another token where fx's stands. A signed payload is compared decoded and
// a signature not at all, since the token sits under it.
func isTwin(dir string, fx fixture, all []fixture) (bool, error) {
	refused, err := treeOf(filepath.Join(dir, fx.file))
	if err != nil {
		return false, err
	}
	for _, rf := range all {
		if !rf.read {
			continue
		}
		read, err := treeOf(filepath.Join(dir, rf.file))
		if err != nil {
			return false, err
		}
		insertion := fx.refusal == "key" || (fx.refusal == "form" && slices.Equal(rf.tokens, []string{""}))
		if insertion && inserted(refused, read, fx.names, fx.refusal == "key") {
			return true, nil
		}
		if !insertion && swapped(refused, read, fx.names) {
			return true, nil
		}
	}
	return false, nil
}

// treeOf is a fixture's files by their path below it, a file fixture's one
// file under the empty path, each in its signed view.
func treeOf(path string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a fixture the caller names
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(path, p)
		if rel == "." {
			rel = ""
		}
		out[filepath.ToSlash(rel)] = signedView(string(b))
		return err
	})
	return out, err
}

// signedView spells each DSSE payload decoded and each signature empty.
func signedView(s string) string {
	s = payloadRE.ReplaceAllStringFunc(s, func(m string) string {
		b, err := base64.StdEncoding.DecodeString(payloadRE.FindStringSubmatch(m)[1])
		if err != nil {
			return m
		}
		return `"payload":` + strconv.Quote(string(b))
	})
	return sigRE.ReplaceAllString(s, `"sig":""`)
}

// swapped says whether refused is read with, in each file that differs,
// every bounded occurrence of planted spelled as the token read holds in
// its place. At least one file must differ.
func swapped(refused, read map[string]string, planted string) bool {
	if !slices.Equal(slices.Sorted(maps.Keys(refused)), slices.Sorted(maps.Keys(read))) {
		return false
	}
	changed := 0
	for rel, r := range refused {
		d := read[rel]
		if r == d {
			continue
		}
		other := tokenAt(r, d, planted)
		if other == "" || replaceBounded(r, planted, other) != d {
			return false
		}
		changed++
	}
	return changed > 0
}

// tokenAt is the token d holds where r first differs from it, when r holds
// planted there: a token of planted's shape and not planted.
func tokenAt(r, d, planted string) string {
	i := commonPrefix(r, d)
	for _, s := range bounded(r, planted) {
		if s > i || i >= s+len(planted) {
			continue
		}
		if other := tokenFrom(d, s); other != "" && other != planted && sameShape(planted, other) {
			return other
		}
	}
	return ""
}

// tokenFrom is the token that starts at s in d, a trailing full stop left out.
func tokenFrom(d string, s int) string {
	end := s
	for end < len(d) && (isTokenByte(d[end]) || d[end] == '.') {
		end++
	}
	return strings.TrimRight(d[s:end], ".")
}

func commonPrefix(a, b string) int {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return i
}

// commonSuffix is how many bytes a and b end alike, outside their first p.
func commonSuffix(a, b string, p int) int {
	s := 0
	for s < len(a)-p && s < len(b)-p && a[len(a)-1-s] == b[len(b)-1-s] {
		s++
	}
	return s
}

func sameShape(a, b string) bool {
	for _, re := range []*regexp.Regexp{numberRE, kindTokenRE, wordRE} {
		if re.MatchString(a) {
			return re.MatchString(b)
		}
	}
	return false
}

// inserted says whether refused is read with text inserted in one file. A
// key is one stretch that names planted and leaves JSON valid, so the member
// alone is what the reader refused; a form may wrap the read file.
func inserted(refused, read map[string]string, planted string, key bool) bool {
	changed, same := changedFiles(refused, read)
	if !same || len(changed) != 1 {
		return false
	}
	r, d := refused[changed[0]], read[changed[0]]
	p := commonPrefix(r, d)
	s := commonSuffix(r, d, p)
	middle, kept := r[p:len(r)-s], d[p:len(d)-s]
	if key {
		return kept == "" && names(middle, planted) && (!json.Valid([]byte(d)) || json.Valid([]byte(r)))
	}
	k := strings.Index(middle, kept)
	if k < 0 {
		return false
	}
	return len(middle) > len(kept)
}

// changedFiles is the files whose text differs between two trees, and
// whether they hold the same files at all.
func changedFiles(a, b map[string]string) ([]string, bool) {
	if !slices.Equal(slices.Sorted(maps.Keys(a)), slices.Sorted(maps.Keys(b))) {
		return nil, false
	}
	var changed []string
	for _, rel := range slices.Sorted(maps.Keys(a)) {
		if a[rel] != b[rel] {
			changed = append(changed, rel)
		}
	}
	return changed, true
}

// names says whether text names tok exactly: not as part of a longer word,
// version or kind.
func names(text, tok string) bool { return tok != "" && len(bounded(text, tok)) > 0 }

// bounded is where tok stands in s with no letter, digit, underscore, hyphen
// or dot joining it to what is beside it; a full stop after it still counts.
func bounded(s, tok string) []int {
	var at []int
	for i := 0; tok != "" && i+len(tok) <= len(s); i++ {
		j := i + len(tok)
		if s[i:j] != tok || (i > 0 && (isTokenByte(s[i-1]) || s[i-1] == '.')) {
			continue
		}
		if j < len(s) && (isTokenByte(s[j]) || (s[j] == '.' && j+1 < len(s) && isTokenByte(s[j+1]))) {
			continue
		}
		at = append(at, i)
	}
	return at
}

func replaceBounded(s, tok, with string) string {
	at := bounded(s, tok)
	var b strings.Builder
	last := 0
	for _, i := range at {
		b.WriteString(s[last:i] + with)
		last = i + len(tok)
	}
	return b.String() + s[last:]
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}
