// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
package fixtures

func routes(r *gin.Engine) {
	r.POST("/transfer", transfer) // expect-finding: go.csrf-missing  covers: gin
	r.POST("/settings", CSRFMiddleware(), settings)
	r.POST("/api/orders", orders)
}

// Depth parity: net/http (Go 1.22 method patterns) and gorilla/mux.
func routesHTTP(mux *http.ServeMux) {
	mux.HandleFunc("POST /payments", pay) // expect-finding: go.csrf-missing  covers: net/http
}

func routesMux(r *mux.Router) {
	r.HandleFunc("/payments", pay).Methods("POST") // expect-finding: go.csrf-missing  covers: gorilla/mux
}

// Depth parity (phase 2): chi's mixed-case method registrations.
func routesChi(r chi.Router) {
	r.Post("/transfer", transfer) // expect-finding: go.csrf-missing  covers: chi
	// Not a finding only because r.With(mw).Post(...) is not seen as a route at all (the
	// receiver r.With(...) fails the router-name regex): a known limit, not a proven guard.
	r.With(CSRFMiddleware()).Post("/settings", settings)
	r.Get("/form", form)
}

// Not routes: HTTP clients share the method names.
func clientCalls(client *resty.Client) {
	http.Post("https://api.example.com/x", "application/json", nil)
	client.R().Post("https://api.example.com/y")
}
