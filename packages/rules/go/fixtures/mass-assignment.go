// scanx-fixture-ignore: *.sql-injection-stored, *.idor-candidate (adjudicates only mass-assignment)
// scanx-fixture-ignore: *.unbounded-read (the unbounded json.NewDecoder(r.Body) decode is adjudicated in unbounded-read.go)
package fixtures

func updateProfile(c *gin.Context) {
	var u User
	if err := c.ShouldBindJSON(&u); err != nil {
		return
	}
	db.Save(&u) // expect-finding: go.mass-assignment  covers: gin
}

// Hardened: bind a request struct and copy the allowed fields onto the loaded model.
func updateProfileSafe(c *gin.Context) {
	var in ProfileInput
	c.ShouldBindJSON(&in)
	var u User
	db.First(&u, c.MustGet("uid"))
	u.Name = in.Name
	db.Save(&u)
}

// Depth parity: net/http + encoding/json, and echo binding.
func updateProfileHTTP(w http.ResponseWriter, r *http.Request) {
	var u User
	json.NewDecoder(r.Body).Decode(&u)
	db.Save(&u) // expect-finding: go.mass-assignment  covers: encoding/json
}

func updateProfileEcho(c echo.Context) error {
	var u User
	if err := c.Bind(&u); err != nil {
		return err
	}
	db.Save(&u) // expect-finding: go.mass-assignment  covers: echo
	return nil
}
