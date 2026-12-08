package fixtures

import (
	"net/http"
	"net/url"
	"text/template"

	"github.com/google/uuid"
)

func parseUser(r *http.Request) {
	template.New("t").Parse(r.FormValue("tpl")) // expect-finding: go.template-injection  covers: text/template
}

// Hardened: fixed template text, user data only as the execution data.
func fixed(w http.ResponseWriter, r *http.Request) {
	t, _ := template.New("t").Parse("<p>{{.}}</p>")
	t.Execute(w, r.FormValue("name"))
}

// Hardened: url.Parse / uuid.Parse of request data are VALIDATION, not templates.
func parseURL(r *http.Request) {
	url.Parse(r.URL.Query().Get("next"))
}

func parseID(r *http.Request) {
	uuid.Parse(r.FormValue("id"))
}

// Depth parity: html/template has the same Parse.
func parseHTMLUser(r *http.Request) {
	htmltemplate.New("t").Parse(r.FormValue("tpl")) // expect-finding: go.template-injection  covers: html/template
}

// Depth parity: pongo2 template from a string.
func parsePongo(r *http.Request) {
	pongo2.FromString(r.FormValue("tpl")) // expect-finding: go.template-injection  covers: pongo2
}

func parsePongoMust(r *http.Request) {
	tpl := pongo2.Must(pongo2.FromString("Hello " + r.FormValue("name"))) // expect-finding: go.template-injection
	_ = tpl
}

// Hardened: constant template text, user data in the context.
func parsePongoSafe(w http.ResponseWriter, r *http.Request) {
	tpl := pongo2.Must(pongo2.FromString("Hello {{ name }}"))
	tpl.ExecuteWriter(pongo2.Context{"name": r.FormValue("name")}, w)
}
