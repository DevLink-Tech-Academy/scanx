package fixtures

import "github.com/golang-jwt/jwt/v5"

func claims(token string) {
	jwt.Parse(token, nil) // expect-finding: go.jwt-unverified  covers: golang-jwt
}

func peek(p *jwt.Parser, token string, c jwt.MapClaims) {
	p.ParseUnverified(token, c) // expect-finding: go.jwt-unverified  covers: golang-jwt
}

// Hardened: a key function that checks the method.
func claimsSafe(token string, kf jwt.Keyfunc) {
	jwt.Parse(token, kf)
}

// Depth parity phase 4: lestrrat-go/jwx (package jwt) with verification off,
// or parsed with options but no key.
func jwxNoVerify(b []byte) {
	jwt.Parse(b, jwt.WithVerify(false)) // expect-finding: go.jwt-unverified  covers: lestrrat-go/jwx
}

func jwxNoKey(b []byte) {
	jwt.Parse(b, jwt.WithValidate(true)) // expect-finding: go.jwt-unverified
}

func jwxInsecure(b []byte) {
	jwt.ParseInsecure(b) // expect-finding: go.jwt-unverified
}

func jwxStringNoVerify(s string) {
	jwt.ParseString(s, jwt.WithVerify(false)) // expect-finding: go.jwt-unverified
}

// Hardened: a pinned algorithm and key, or a key set.
func jwxVerified(b []byte, key interface{}) {
	jwt.Parse(b, jwt.WithKey(jwa.RS256, key), jwt.WithValidate(true))
}

func jwxKeySet(b []byte, set interface{}) {
	jwt.ParseString(string(b), jwt.WithKeySet(set))
}

// golang-jwt with a key function and parser options is verified.
func claimsWithOptions(token string, kf jwt.Keyfunc) {
	jwt.Parse(token, kf, jwt.WithValidMethods([]string{"RS256"}))
}
