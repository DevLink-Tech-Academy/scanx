// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration, *.sql-injection-stored (adjudicates only entity-exposure)
package fixtures

func getUser(c *gin.Context) {
	var u User
	db.First(&u, c.Param("id"))
	c.JSON(200, u) // expect-finding: go.entity-exposure  covers: gin
}

// Hardened: rendered through a response struct.
func getUserSafe(c *gin.Context) {
	var u User
	db.First(&u, c.Param("id"))
	c.JSON(200, toUserResponse(u))
}

// Depth parity: echo handler returning the gorm model.
func getUserEcho(c echo.Context) error {
	var u User
	db.First(&u, c.Param("id"))
	return c.JSON(200, u) // expect-finding: go.entity-exposure  covers: echo
}

// Depth parity phase 3: net/http handler encoding the gorm model.
func getUserHTTP(w http.ResponseWriter, r *http.Request) {
	var u User
	db.First(&u, r.URL.Query().Get("id"))
	json.NewEncoder(w).Encode(u) // expect-finding: go.entity-exposure  covers: net/http
}

// Hardened: encodes a response struct; an encoder of a value no ORM loaded.
func getUserHTTPSafe(w http.ResponseWriter, r *http.Request) {
	var u User
	db.First(&u, r.URL.Query().Get("id"))
	json.NewEncoder(w).Encode(toUserResponse(u))
	status := map[string]string{"ok": "true"}
	json.NewEncoder(w).Encode(status)
}

// Fix pass: the same model encoded to stdout or a backup file is not a response.
func dumpUser(id int) {
	var m User
	db.First(&m, id)
	json.NewEncoder(os.Stdout).Encode(m)
	f, _ := os.Create("backup.json")
	json.NewEncoder(f).Encode(m)
}

// A handler whose writer parameter has another usual name still reports.
func getUserHTTP2(rw http.ResponseWriter, r *http.Request) {
	var m User
	db.First(&m, r.URL.Query().Get("id"))
	json.NewEncoder(rw).Encode(m) // expect-finding: go.entity-exposure
}
