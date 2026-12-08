// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
package fixtures

func routes(r *gin.Engine) {
	r.GET("/admin/users", users) // expect-finding: go.route-unauthenticated  covers: gin
	r.GET("/profile", AuthRequired(), profile)
	r.GET("/items", items)
}

// Depth parity: echo, net/http (Go 1.22 method patterns) and gorilla/mux.
func routesEcho(e *echo.Echo) {
	e.GET("/admin/stats", stats) // expect-finding: go.route-unauthenticated  covers: echo
}

func routesHTTP(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/stats", stats) // expect-finding: go.route-unauthenticated  covers: net/http
}

func routesMux(r *mux.Router) {
	r.HandleFunc("/admin/stats", stats).Methods("GET") // expect-finding: go.route-unauthenticated  covers: gorilla/mux
}

// Depth parity (phase 5): chi's mixed-case method registrations.
func routesChi(r chi.Router) {
	r.Get("/admin/users", users) // expect-finding: go.route-unauthenticated  covers: chi
	// Hardened: the handler is wrapped in an auth guard.
	r.Get("/account", requireAuth(account))
	r.Get("/items", items)
}

// Not routes: HTTP clients and ordinary receivers share the method name.
func notChiRoutes(client *resty.Client, cache *lru.Cache) {
	http.Get("https://api.example.com/admin/users")
	client.R().Get("https://api.example.com/admin/users")
	cache.Get("/admin/users")
}
