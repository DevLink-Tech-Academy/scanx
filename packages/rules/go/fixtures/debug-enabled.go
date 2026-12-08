package fixtures

import "github.com/gin-gonic/gin"

// Depth parity (phase 5): importing net/http/pprof (its init) registers /debug/pprof on the default mux.
import _ "net/http/pprof" // expect-finding: go.debug-enabled  covers: net/http/pprof

// Hardened: runtime/pprof writes profiles programmatically and serves nothing.
import "runtime/pprof"

func setup() {
	gin.SetMode(gin.DebugMode) // expect-finding: go.debug-enabled  covers: gin
}

// Hardened.
func setupSafe() {
	gin.SetMode(gin.ReleaseMode)
}

// Depth parity: echo debug mode.
func setupEcho(e *echo.Echo) {
	e.Debug = true // expect-finding: go.debug-enabled  covers: echo
}

// Hardened.
func setupEchoSafe(e *echo.Echo) {
	e.Debug = false
}
