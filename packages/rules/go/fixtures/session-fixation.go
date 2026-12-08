// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.csrf-missing, *.user-enumeration, *.idor-candidate
package fixtures

func routes(r *gin.Engine) {
	r.POST("/login", login) // expect-finding: go.session-fixation  covers: gorilla/sessions
	r.POST("/signin", signin)
}

func login(c *gin.Context) {
	session, _ := store.Get(c.Request, "s")
	session.Values["user"] = c.PostForm("user")
	session.Save(c.Request, c.Writer)
}

// Hardened: the session token is renewed at login (scs).
func signin(c *gin.Context) {
	sm.RenewToken(c.Request.Context())
	sm.Put(c.Request.Context(), "user", c.PostForm("user"))
}

// Depth parity: scs session manager without RenewToken.
func routesScs(r *gin.Engine) {
	r.POST("/log-in", logIn) // expect-finding: go.session-fixation  covers: scs
}

func logIn(c *gin.Context) {
	sm.Put(c.Request.Context(), "user", c.PostForm("user"))
}
