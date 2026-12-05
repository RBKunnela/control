package checkpointfile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
)

// members is one JSON object's members, each value as its bytes stand.
type members map[string]json.RawMessage

// object reads raw as one JSON object holding only members named in allowed,
// each at most once, and every member named in required. A null value is
// refused. Nothing may follow the object.
func object(raw []byte, allowed, required []string) (members, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	m := members{}
	for dec.More() {
		if err := m.next(dec, allowed); err != nil {
			return nil, err
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("bytes after the object")
	}
	for _, name := range required {
		if _, ok := m[name]; !ok {
			return nil, fmt.Errorf("%s: required", name)
		}
	}
	return m, nil
}

// next reads one member: a name in allowed not read before, and a value
// that is not null.
func (m members) next(dec *json.Decoder, allowed []string) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("not a JSON object")
	}
	name, _ := tok.(string)
	if !slices.Contains(allowed, name) {
		return errors.New("a member this format does not have")
	}
	if _, twice := m[name]; twice {
		return fmt.Errorf("%s: given twice", name)
	}
	var v json.RawMessage
	if dec.Decode(&v) != nil {
		return fmt.Errorf("%s: not JSON", name)
	}
	if string(v) == "null" {
		return fmt.Errorf("%s: null", name)
	}
	m[name] = v
	return nil
}

func (m members) str(name string) (string, error) {
	var s string
	if json.Unmarshal(m[name], &s) != nil {
		return "", fmt.Errorf("%s: not a string", name)
	}
	return s, nil
}

// count reads a member as a non-negative integer in plain decimal.
func (m members) count(name string) (uint64, error) {
	raw := string(m[name])
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != raw {
		return 0, fmt.Errorf("%s: not a count", name)
	}
	return n, nil
}

func (m members) flag(name string) (bool, error) {
	switch string(m[name]) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s: not true or false", name)
}

// list reads an absent member as no values, and a present one as a list of
// strings.
func (m members) list(name string) ([]string, error) {
	raw, ok := m[name]
	if !ok {
		return nil, nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil, fmt.Errorf("%s: not a list of strings", name)
	}
	return out, nil
}

// base64 reads a member as standard base64 in the one spelling it encodes
// back to.
func (m members) base64(name string) ([]byte, error) {
	s, err := m.str(name)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("%s: not standard base64", name)
	}
	return b, nil
}
