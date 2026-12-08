package fixtures

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func find(r *http.Request) {
	ldap.NewSearchRequest("ou=users", 2, 0, 0, 0, false, "(uid="+r.FormValue("u")+")", nil, nil) // expect-finding: go.ldap-injection  covers: go-ldap
}

// Hardened: escaped filter value.
func findSafe(r *http.Request) {
	ldap.NewSearchRequest("ou=users", 2, 0, 0, 0, false, "(uid="+ldap.EscapeFilter(r.FormValue("u"))+")", nil, nil)
}
