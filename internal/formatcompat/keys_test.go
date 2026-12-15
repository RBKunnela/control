package formatcompat

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
)

// fixtureKey is the key called name that signed the signed fixtures, derived
// from its name, so the tree holds no PEM text of a key; the private key
// file fixture is the PKCS#8 form of the one called signer.
func fixtureKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("formatcompat/" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func fixturePublic(name string) ed25519.PublicKey {
	return fixtureKey(name).Public().(ed25519.PublicKey)
}

// fixtureKeyring pins the keys called names under their ids.
func fixtureKeyring(names ...string) bundle.Keyring {
	ring := bundle.Keyring{}
	for _, n := range names {
		pub := fixturePublic(n)
		ring[policykey.KeyID(pub)] = pub
	}
	return ring
}
