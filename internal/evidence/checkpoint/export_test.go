package checkpoint

// VerifySteps is Verify, and the links its walks followed.
func VerifySteps(in Input) (Report, int, error) {
	rep, t, err := verify(in)
	if t == nil {
		return rep, 0, err
	}
	return rep, t.steps, err
}

// WithDefaults is l with each zero field at its default.
func (l Limits) WithDefaults() Limits { return l.withDefaults() }
