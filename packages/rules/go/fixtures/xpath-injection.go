package fixtures

import (
	"net/http"

	"github.com/antchfx/xmlquery"
)

func find(r *http.Request, doc *xmlquery.Node) []*xmlquery.Node {
	return xmlquery.Find(doc, "//user[name='"+r.FormValue("name")+"']") // expect-finding: go.xpath-injection  covers: xmlquery
}

// Hardened: constant expression.
func findSafe(doc *xmlquery.Node) []*xmlquery.Node {
	return xmlquery.Find(doc, "//user")
}

// Depth parity: htmlquery and antchfx/xpath.
func findHTML(r *http.Request, doc *html.Node) []*html.Node {
	return htmlquery.Find(doc, "//a[@id='"+r.FormValue("id")+"']") // expect-finding: go.xpath-injection  covers: htmlquery
}

func compileXPath(r *http.Request) {
	xpath.Compile("//user[name='" + r.FormValue("name") + "']") // expect-finding: go.xpath-injection  covers: antchfx/xpath
}

// Hardened: constant expression.
func compileXPathSafe() {
	xpath.Compile("//user")
}
