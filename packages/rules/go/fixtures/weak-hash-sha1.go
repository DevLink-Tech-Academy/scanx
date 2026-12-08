package fixtures

import (
	"crypto/sha1"
	"crypto/sha256"
)

func weakHashSha1() {
	_ = sha1.New() // expect-finding: go.weak-hash-sha1  covers: crypto/sha1
}

func strongHashFromSha1Fixture() {
	_ = sha256.New()
}

// Depth parity phase 4: the one-shot sha1.Sum over a password / secret / token.
func sha1SumToken(apiToken string) [20]byte {
	return sha1.Sum([]byte(apiToken)) // expect-finding: go.weak-hash-sha1  covers: sha1.Sum
}

// Not a security use: a content checksum / git-style object id.
func sha1SumContent(content []byte) [20]byte {
	return sha1.Sum(content)
}

// Strong one-shot digest.
func sha256SumToken(apiToken string) [32]byte {
	return sha256.Sum256([]byte(apiToken))
}
