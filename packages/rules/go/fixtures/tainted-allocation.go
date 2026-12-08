package fixtures

import (
	"net/http"
	"strconv"
	"strings"
)

func buf(r *http.Request) []byte {
	n, _ := strconv.Atoi(r.FormValue("n"))
	return make([]byte, n) // expect-finding: go.tainted-allocation  covers: make
}

func rep(r *http.Request) string {
	n, _ := strconv.Atoi(r.FormValue("n"))
	return strings.Repeat("x", n) // expect-finding: go.tainted-allocation  covers: strings / bytes Repeat
}

// Hardened: constant size.
func bufSafe() []byte {
	return make([]byte, 4096)
}
