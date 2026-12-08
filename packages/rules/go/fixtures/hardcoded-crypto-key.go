package fixtures

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"os"
)

func aesKey() {
	aes.NewCipher([]byte("0123456789abcdef")) // expect-finding: go.hardcoded-crypto-key  covers: crypto/aes
}

func macKey() {
	hmac.New(sha256.New, []byte("hmac-secret")) // expect-finding: go.hardcoded-crypto-key  covers: crypto/hmac
}

// Hardened: key from the environment.
func aesKeyEnv() {
	aes.NewCipher([]byte(os.Getenv("APP_KEY")))
}

// Depth parity: golang-jwt signing secret.
func signToken(t *jwt.Token) {
	t.SignedString([]byte("jwt-signing-secret")) // expect-finding: go.hardcoded-crypto-key  covers: golang-jwt
}

// Hardened: secret from the environment.
func signTokenEnv(t *jwt.Token) {
	t.SignedString([]byte(os.Getenv("JWT_SECRET")))
}
