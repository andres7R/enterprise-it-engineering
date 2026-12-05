// Synthetic laboratory file. Demonstrates a mixed estate: a post-quantum KEM
// alongside classical signatures, which is what a transition actually looks
// like mid-flight.
package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

// MLKEM768 is referenced so the inventory records that the capability exists.
const KeyEncapsulation = "ML-KEM-768"

func NewIdentityKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
}
