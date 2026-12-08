package fixtures

import (
	"crypto/md5"
	"crypto/sha256"
)

func weakHashMd5() {
	_ = md5.New() // expect-finding: go.weak-hash-md5  covers: crypto/md5
}

func strongHashFromMd5Fixture() {
	_ = sha256.New()
}

// Depth parity phase 4: the one-shot md5.Sum over a password / secret / token.
func md5SumPassword(password string) [16]byte {
	return md5.Sum([]byte(password)) // expect-finding: go.weak-hash-md5  covers: md5.Sum
}

func md5SumUserSecret(u Account, salt string) [16]byte {
	return md5.Sum([]byte(salt + u.Password)) // expect-finding: go.weak-hash-md5
}

type Account struct{ Password string }

// Not a security use: a content checksum / ETag / cache key.
func md5SumEtag(body []byte) [16]byte {
	return md5.Sum(body)
}

func md5SumCacheKey(url string) [16]byte {
	return md5.Sum([]byte(url))
}

// Not a secret: an NLP tokenizer input / token list fingerprint.
func md5SumTokenizer(tokenizerInput string) [16]byte {
	return md5.Sum([]byte(tokenizerInput))
}

func md5SumTokens(tokens string) [16]byte {
	return md5.Sum([]byte(tokens))
}

// Strong one-shot digest of a password-derived value.
func sha256SumPassword(password string) [32]byte {
	return sha256.Sum256([]byte(password))
}
