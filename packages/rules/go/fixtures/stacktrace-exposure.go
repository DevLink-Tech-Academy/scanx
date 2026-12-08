package fixtures

import (
	"net/http"
	"runtime/debug"
)

func handle(w http.ResponseWriter) {
	http.Error(w, string(debug.Stack()), http.StatusInternalServerError) // expect-finding: go.stacktrace-exposure  covers: net/http
}

// Hardened: http.Error(w, err.Error(), 500) returns an error's TEXT — the idiomatic
// Go handler shape (govwa) — not a stack trace.
func handleIdiom(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

// Hardened: generic message.
func handleSafe(w http.ResponseWriter, err error) {
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// Depth parity: gin and echo responses.
func handleGin(c *gin.Context) {
	c.String(http.StatusInternalServerError, string(debug.Stack())) // expect-finding: go.stacktrace-exposure  covers: gin
}

func handleEcho(c echo.Context) error {
	return c.JSON(http.StatusInternalServerError, string(debug.Stack())) // expect-finding: go.stacktrace-exposure  covers: echo
}

// Hardened: generic message.
func handleGinSafe(c *gin.Context) {
	c.String(http.StatusInternalServerError, "internal error")
}
