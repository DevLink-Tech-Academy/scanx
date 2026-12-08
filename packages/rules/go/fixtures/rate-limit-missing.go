// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
package fixtures

func routes(r *gin.Engine) {
	r.POST("/login", login) // expect-finding: go.rate-limit-missing  covers: gin
	r.POST("/reset", RateLimiter(), reset)
}

// Depth parity: echo, net/http (Go 1.22 method patterns) and gorilla/mux.
func routesEcho(e *echo.Echo) {
	e.POST("/signin", signin) // expect-finding: go.rate-limit-missing  covers: echo
}

func routesHTTP(mux *http.ServeMux) {
	mux.HandleFunc("POST /forgot", forgot) // expect-finding: go.rate-limit-missing  covers: net/http
}

func routesMux(r *mux.Router) {
	r.HandleFunc("/otp", otp).Methods("POST") // expect-finding: go.rate-limit-missing  covers: gorilla/mux
}

// Depth parity (phase 5): chi's mixed-case method registrations.
func routesChi(r chi.Router) {
	r.Post("/login", login) // expect-finding: go.rate-limit-missing  covers: chi
	r.Put("/password/reset", resetPassword) // expect-finding: go.rate-limit-missing
	// Hardened: the handler is wrapped in a rate limiter.
	r.Post("/signin", rateLimit(signin))
	r.Post("/orders", createOrder)
}

// Not routes: HTTP clients share the method names.
func notChiRoutes(client *resty.Client) {
	http.Post("https://auth.example.com/login", "application/json", nil)
	client.R().Put("https://auth.example.com/password/reset")
}
