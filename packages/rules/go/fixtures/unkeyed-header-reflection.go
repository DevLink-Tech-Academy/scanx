package fixtures

import "net/http"

func link(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	http.Redirect(w, r, "https://"+host+"/home", 302) // expect-finding: go.unkeyed-header-reflection expect-finding: go.open-redirect  covers: net/http
}

// Hardened: a configured origin.
func linkSafe(w http.ResponseWriter, r *http.Request, configured string) {
	http.Redirect(w, r, "https://"+configured+"/home", 302)
}

// Depth parity: gin response body.
func linkGin(c *gin.Context) {
	host := c.GetHeader("X-Forwarded-Host")
	c.String(200, "https://"+host+"/home") // expect-finding: go.unkeyed-header-reflection  covers: gin
}
