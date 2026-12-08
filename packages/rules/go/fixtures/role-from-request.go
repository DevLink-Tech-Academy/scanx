package fixtures

import "net/http"

type Account struct{ Role, Nickname string }

func promote(r *http.Request, a *Account) {
	a.Role = r.FormValue("role") // expect-finding: go.role-from-request  covers: net/http
}

// Hardened.
func promoteSafe(r *http.Request, a *Account) {
	a.Role = "member"
	a.Nickname = r.FormValue("nick")
}

// Depth parity: gin form field.
func promoteGin(c *gin.Context, a *Account) {
	a.Role = c.PostForm("role") // expect-finding: go.role-from-request  covers: gin
}
