package fixtures

import "crypto/cipher"

func literalIv(b cipher.Block) {
	cipher.NewCBCEncrypter(b, []byte("0000000000000000")) // expect-finding: go.static-iv  covers: crypto/cipher
}

func zeroIv(b cipher.Block) {
	cipher.NewCTR(b, make([]byte, 16)) // expect-finding: go.static-iv
}

// Hardened: random IV.
func randomIv(b cipher.Block, iv []byte) {
	cipher.NewCBCEncrypter(b, iv)
}

// Depth parity phase 4: an AEAD (GCM / chacha20poly1305) nonce that is a
// literal or a zero-filled slice.
func literalNonce(aead cipher.AEAD, msg []byte) []byte {
	return aead.Seal(nil, []byte("fixednonce12"), msg, nil) // expect-finding: go.static-iv  covers: cipher.AEAD nonce
}

func zeroNonceOpen(gcm cipher.AEAD, ct []byte) ([]byte, error) {
	return gcm.Open(nil, make([]byte, 12), ct, nil) // expect-finding: go.static-iv
}

// Hardened: a fresh random nonce per message (prefixed to the ciphertext).
func randomNonce(aead cipher.AEAD, nonce, msg []byte) []byte {
	return aead.Seal(nonce, nonce, msg, nil)
}

// Not a cipher: an ordinary Seal / Open method on another type.
func sealEnvelope(env Envelope, msg []byte) {
	env.Seal(nil, []byte("header"), msg, nil)
}

type Envelope interface{ Seal(a, b, c, d []byte) []byte }
