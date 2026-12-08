package fixtures

import "crypto/tls"

func legacy() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10} // expect-finding: go.weak-tls-version  covers: crypto/tls
}

func legacyMax() *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS11} // expect-finding: go.weak-tls-version
}

// Hardened: TLS 1.2+.
func modern() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
