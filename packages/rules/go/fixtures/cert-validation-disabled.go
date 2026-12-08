package fixtures

import "crypto/tls"

func insecureClient() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} // expect-finding: go.cert-validation-disabled  covers: crypto/tls
}

// Hardened: verification on.
func secureClient() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false}
}
