// scanx-fixture-ignore: *.entity-exposure, *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration, *.sql-injection-stored (adjudicates only its own route rule)
package fixtures

func routes(r *gin.Engine) {
	r.GET("/orders/:id", getOrder)        // expect-finding: go.idor-candidate  covers: gorm
	r.DELETE("/orders/:id", deleteOrder)  // expect-finding: go.idor-candidate
	r.GET("/mine/:id", getMine)
	r.GET("/config", getConfig)
}

func getOrder(c *gin.Context) {
	var o Order
	db.First(&o, c.Param("id"))
	c.JSON(200, o)
}

func deleteOrder(c *gin.Context) {
	db.Delete(&Order{}, c.Param("id"))
}

// Hardened: the loaded record's owner is checked against the authenticated user.
func getMine(c *gin.Context) {
	var o Order
	db.First(&o, c.Param("id"))
	if o.UserID != c.MustGet("uid") {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, o)
}

// Not IDOR: a constant id.
func getConfig(c *gin.Context) {
	var cfg Config
	db.First(&cfg, 1)
	c.JSON(200, cfg)
}

// Depth parity: sqlx Get by a client-supplied id.
func routesSqlx(r *gin.Engine) {
	r.GET("/invoices/:id", getInvoice) // expect-finding: go.idor-candidate  covers: sqlx
}

func getInvoice(c *gin.Context) {
	var inv Invoice
	sdb.Get(&inv, "SELECT * FROM invoices WHERE id = $1", c.Param("id"))
	c.JSON(200, inv)
}

// Depth parity (phase 5): database/sql QueryRow(...).Scan by a client-supplied id.
func routesSQL(mux *http.ServeMux) {
	mux.HandleFunc("GET /accounts/{id}", getAccount) // expect-finding: go.idor-candidate  covers: database/sql
	mux.HandleFunc("GET /my/accounts/{id}", getMyAccount)
	mux.HandleFunc("GET /plans/current", getPlan)
}

func getAccount(w http.ResponseWriter, r *http.Request) {
	var a Account
	sqlDB.QueryRow("SELECT id, name, balance FROM accounts WHERE id = $1", r.PathValue("id")).Scan(&a.ID, &a.Name, &a.Balance)
	json.NewEncoder(w).Encode(a)
}

// Hardened: the query is scoped to the authenticated owner.
func getMyAccount(w http.ResponseWriter, r *http.Request) {
	var a Account
	sqlDB.QueryRowContext(r.Context(), "SELECT id, name FROM accounts WHERE id = $1 AND owner_id = $2", r.PathValue("id"), currentUser(r)).Scan(&a.ID, &a.Name)
	json.NewEncoder(w).Encode(a)
}

// Not IDOR: a constant id.
func getPlan(w http.ResponseWriter, r *http.Request) {
	var p Plan
	sqlDB.QueryRow("SELECT id, name FROM plans WHERE id = $1", 1).Scan(&p.ID, &p.Name)
	json.NewEncoder(w).Encode(p)
}
