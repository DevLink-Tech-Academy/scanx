package fixtures

type User struct{ Password, PasswordHash string }

func login(u User, input string) bool {
	return u.Password == input // expect-finding: go.plaintext-password-compare  covers: == comparison
}

// Hardened.
func loginSafe(u User, input string, check func(string, string) bool) bool {
	return check(u.PasswordHash, input)
}

// Depth parity phase 4: a constant-time compare is still a plaintext password compare.
func loginConstantTime(u User, input string) bool {
	return subtle.ConstantTimeCompare([]byte(u.Password), []byte(input)) == 1 // expect-finding: go.plaintext-password-compare  covers: crypto/subtle
}

// Hardened: a constant-time compare of digests, and of an API token (not a password).
func loginConstantTimeHash(u User, input string, digest func(string) string) bool {
	return subtle.ConstantTimeCompare([]byte(u.PasswordHash), []byte(digest(input))) == 1
}

func apiKeyConstantTime(cfg Settings, presented string) bool {
	return subtle.ConstantTimeCompare([]byte(cfg.APIKey), []byte(presented)) == 1
}

type Settings struct{ APIKey string }
