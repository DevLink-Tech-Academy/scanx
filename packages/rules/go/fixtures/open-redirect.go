package fixtures

import "net/http"

func next(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound) // expect-finding: go.open-redirect  covers: net/http
}

// Hardened: constant target.
func home(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/home", http.StatusFound)
}

// Depth parity: gin and echo redirects.
func nextGin(c *gin.Context) {
	c.Redirect(http.StatusFound, c.Query("next")) // expect-finding: go.open-redirect  covers: gin
}

func nextEcho(c echo.Context) error {
	return c.Redirect(http.StatusFound, c.QueryParam("next")) // expect-finding: go.open-redirect  covers: echo
}

// Hardened: constant target.
func homeGin(c *gin.Context) {
	c.Redirect(http.StatusFound, "/home")
}

// Depth parity phase 2: fiber's location-first redirect.
func nextFiber(c *fiber.Ctx) error {
	return c.Redirect(c.Query("next")) // expect-finding: go.open-redirect  covers: fiber
}

func nextFiberStatus(c *fiber.Ctx) error {
	return c.Redirect(c.Query("next"), fiber.StatusSeeOther) // expect-finding: go.open-redirect
}

// Hardened: constant fiber target; a rewrite-rule table's Redirect is not an HTTP redirect.
func homeFiber(c *fiber.Ctx, rules *RuleSet) error {
	rules.Redirect(c.Query("from"))
	return c.Redirect("/home")
}
