package fixtures

import (
	"net/http"
	"regexp"
)

func search(r *http.Request) {
	regexp.MustCompile(r.FormValue("q")) // expect-finding: go.regex-injection  covers: regexp
}

// Hardened: QuoteMeta.
func searchSafe(r *http.Request) {
	regexp.MustCompile(regexp.QuoteMeta(r.FormValue("q")))
}

// Depth parity: dlclark/regexp2 (a backtracking engine).
func search2(r *http.Request) {
	regexp2.Compile(r.FormValue("q"), regexp2.None) // expect-finding: go.regex-injection  covers: regexp2
}

func search2Must(r *http.Request) {
	regexp2.MustCompile("^"+r.FormValue("q")+"$", 0) // expect-finding: go.regex-injection
}

// Hardened: escaped user input.
func search2Safe(r *http.Request) {
	regexp2.MustCompile(regexp2.Escape(r.FormValue("q")), 0)
}
