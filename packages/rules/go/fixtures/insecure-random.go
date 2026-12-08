package fixtures

import (
	"fmt"
	"math/rand"
)

func generateResetToken() string {
	return fmt.Sprint(rand.Intn(1000000)) // expect-finding: go.insecure-random  covers: math/rand
}

// Hardened: a non-security use.
func pickServer(n int) int {
	return rand.Intn(n)
}

// Depth parity: math/rand/v2.
func newSessionToken() uint64 {
	return rand.Uint64() // expect-finding: go.insecure-random  covers: math/rand/v2
}

func generateOtpCode() int {
	return rand.IntN(1000000) // expect-finding: go.insecure-random  covers: math/rand/v2
}
