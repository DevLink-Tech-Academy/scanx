package fixtures

import (
	"io"
	"io/ioutil"
	"net/http"
)

func read(r *http.Request) {
	io.ReadAll(r.Body) // expect-finding: go.unbounded-read  covers: io
}

func readOld(req *http.Request) {
	ioutil.ReadAll(req.Body) // expect-finding: go.unbounded-read  covers: io/ioutil
}

// Hardened: a bounded reader (the rule is pattern-level: the MaxBytesReader
// wrap is what makes this form silent).
func readBounded(w http.ResponseWriter, r *http.Request) {
	io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
}

// Hardened (Plan 9): the body was bounded earlier in the handler.
func readReassigned(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	io.ReadAll(r.Body)
}

// Depth parity: gin request body.
func readGin(c *gin.Context) {
	io.ReadAll(c.Request.Body) // expect-finding: go.unbounded-read  covers: gin
}

// Depth parity (phase 5): a streaming JSON decode of the request body with no size limit.
func decode(w http.ResponseWriter, r *http.Request) {
	var in Input
	json.NewDecoder(r.Body).Decode(&in) // expect-finding: go.unbounded-read  covers: encoding/json
}

func decodeGin(c *gin.Context) {
	var in Input
	json.NewDecoder(c.Request.Body).Decode(&in) // expect-finding: go.unbounded-read
}

// Hardened: the body is bounded first.
func decodeBounded(w http.ResponseWriter, r *http.Request) {
	var in Input
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	json.NewDecoder(r.Body).Decode(&in)
}

// Not a request: an HTTP client decoding a response it asked for.
func decodeResponse() {
	var out Output
	resp, _ := http.Get("https://api.example.com/x")
	json.NewDecoder(resp.Body).Decode(&out)
}
