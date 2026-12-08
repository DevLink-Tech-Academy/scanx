// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.csrf-missing, *.session-fixation, *.idor-candidate
package fixtures

func routes(r *gin.Engine) {
	r.POST("/login", login) // expect-finding: go.user-enumeration  covers: gin
	r.POST("/signin", signin)
}

func login(c *gin.Context) {
	c.JSON(401, gin.H{"error": "user not found"})
}

// Hardened: one generic message.
func signin(c *gin.Context) {
	c.JSON(401, gin.H{"error": "invalid credentials"})
}

// Depth parity: net/http handler.
func routesHTTP(mux *http.ServeMux) {
	mux.HandleFunc("POST /forgot", forgot) // expect-finding: go.user-enumeration  covers: net/http
}

func forgot(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "no account with that email", http.StatusNotFound)
}
