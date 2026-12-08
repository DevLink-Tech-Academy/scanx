package fixtures

import "net/http"

func setIt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Trace", r.FormValue("t")) // expect-finding: go.header-injection  covers: net/http
}

// Hardened: constant header.
func fixed(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
}

// Depth parity: echo response header.
func setEcho(c echo.Context) error {
	c.Response().Header().Set("X-Trace", c.QueryParam("t")) // expect-finding: go.header-injection  covers: echo
	return nil
}

// Depth parity: gin response header.
func setGin(c *gin.Context) {
	c.Header("X-Trace", c.Query("t")) // expect-finding: go.header-injection  covers: gin
}

// Hardened: constant header value.
func setGinSafe(c *gin.Context) {
	c.Header("X-Frame-Options", "DENY")
}
