package fixtures

import (
	"io/ioutil"
	"os"
)

func scratch(data []byte) {
	ioutil.WriteFile("/tmp/report.csv", data, 0644) // expect-finding: go.insecure-tempfile  covers: io/ioutil
	os.Create("/tmp/upload.bin") // expect-finding: go.insecure-tempfile  covers: os
}

// Hardened: CreateTemp picks a unique name.
func scratchSafe() {
	os.CreateTemp("", "report-*.csv")
}
