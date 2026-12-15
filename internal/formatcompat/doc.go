// Package formatcompat runs the fixtures in testdata/formats through each
// format's own reader: the files it must read and the files it must refuse.
// Only tests import it; it is never linked into a binary.
package formatcompat
