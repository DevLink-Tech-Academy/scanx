// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
package fixtures

func routes(r *gin.Engine) {
	r.POST("/transfer", transfer) // expect-finding: go.route-missing-authz  covers: gin
	r.POST("/account/delete", AuthRequired(), deleteAccount)
	http.HandleFunc("/admin/reset", auth(adminReset))
	r.POST("/login", login)
}

// Depth parity: echo, net/http (Go 1.22 method patterns) and gorilla/mux.
func routesEcho(e *echo.Echo) {
	e.POST("/payments", pay) // expect-finding: go.route-missing-authz  covers: echo
}

func routesHTTP(mux *http.ServeMux) {
	mux.HandleFunc("POST /payments", pay) // expect-finding: go.route-missing-authz  covers: net/http
}

func routesMux(r *mux.Router) {
	r.HandleFunc("/payments", pay).Methods("POST") // expect-finding: go.route-missing-authz  covers: gorilla/mux
}

// Depth parity (phase 5): chi's mixed-case method registrations.
func routesChi(r chi.Router) {
	r.Post("/transfer", transfer) // expect-finding: go.route-missing-authz  covers: chi
	r.Put("/orders/{id}", updateOrder) // expect-finding: go.route-missing-authz
	r.Patch("/orders/{id}", patchOrder) // expect-finding: go.route-missing-authz
	r.Delete("/orders/{id}", deleteOrder) // expect-finding: go.route-missing-authz
	// Hardened: the handler is wrapped in an auth guard.
	r.Delete("/account", auth(deleteAccount))
	r.Post("/login", login)
	r.Get("/orders", listOrders)
}

// Not routes: HTTP clients and ordinary receivers share the method names.
func notChiRoutes(client *resty.Client, cache *lru.Cache) {
	http.Post("https://api.example.com/transfer", "application/json", nil)
	client.R().Put("https://api.example.com/orders/1")
	cache.Delete("/orders/1")
}
