package listenerauth

// CountCompares counts each digest comparison t makes from now on.
func (t *TokenFile) CountCompares() *int {
	n := new(int)
	inner := t.compare
	t.compare = func(a, b []byte) int {
		*n++
		return inner(a, b)
	}
	return n
}
