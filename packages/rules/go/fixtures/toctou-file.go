package fixtures

import "os"

func save(p string, data []byte) {
	if _, err := os.Stat(p); os.IsNotExist(err) {
		os.WriteFile(p, data, 0600) // expect-finding: go.toctou-file  covers: os
	}
}

// Hardened: exclusive create.
func saveSafe(p string, data []byte) {
	f, _ := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	f.Write(data)
}
