// Package detector holds what admits a detector outside the product and what
// it writes: the descriptor an authority signs to admit it, the batch of
// findings the detector signs, the rank that caps a finding's source, and
// the finding ids of both the built-in detector and the others.
//
// The package's own code reads no clock, file, network or randomness: every
// check takes the time and what it judges against as arguments. Its purity
// test holds each non-test file to a list of the imports it may name; refuses
// by name time.Now, Since, Until, After, AfterFunc, Tick, NewTicker, NewTimer,
// Sleep, LoadLocation and Local, ed25519.GenerateKey, and the methods Local,
// Zone, ZoneBounds and IsDST; and of policykey, operators and trust allows
// only the names it lists. It does not follow the code of what is imported.
//
// A detector's rule ids are its own namespace: two detectors may name one
// rule id, and a finding's id and record name the detector it is of, so
// neither speaks for the other or for the built-in detector.
package detector
