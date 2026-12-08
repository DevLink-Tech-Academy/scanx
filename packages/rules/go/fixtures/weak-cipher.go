package fixtures

import (
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
)

func weakDes(key []byte) {
	des.NewCipher(key) // expect-finding: go.weak-cipher  covers: crypto/des
}

func weakRc4(key []byte) {
	rc4.NewCipher(key) // expect-finding: go.weak-cipher  covers: crypto/rc4
}

// Hardened: AES (used with GCM by the caller).
func strongAes(key []byte) {
	aes.NewCipher(key)
}

// Depth parity: golang.org/x/crypto/blowfish.
func weakBlowfish(key []byte) {
	blowfish.NewCipher(key) // expect-finding: go.weak-cipher  covers: golang.org/x/crypto/blowfish
}
