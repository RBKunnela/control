package formatcompat

import "os"

// bytesOf reads a file fixture whole and hands it to parse.
func bytesOf(parse func([]byte) error) func(string) error {
	return func(path string) error {
		b, err := os.ReadFile(path) //nolint:gosec // G304: a fixture Run staged
		if err != nil {
			return err
		}
		return parse(b)
	}
}
