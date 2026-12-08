package fixtures

import (
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"os"
)

func fprintf(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("name")) // expect-finding: go.xss  covers: net/http
}

func writeBytes(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("<p>" + r.URL.Query().Get("q") + "</p>")) // expect-finding: go.xss
}

func writeString(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, r.FormValue("q")) // expect-finding: go.xss
}

func trustedHTML(r *http.Request) template.HTML {
	return template.HTML(r.FormValue("bio")) // expect-finding: go.xss  covers: html/template
}

// Hardened: escaped; and a log line is not a response.
func escaped(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(r.FormValue("name")))
}

func logged(r *http.Request) {
	fmt.Fprintf(os.Stderr, "name=%s\n", r.FormValue("name"))
}

// Hardened: printing a database error to the response is not reflected input.
func dbError(w http.ResponseWriter, db *sql.DB) {
	_, err := db.Query("SELECT 1")
	fmt.Fprintf(w, "error: %v", err)
}

// Depth parity phase 2: gin raw HTML output.
func ginData(c *gin.Context) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<p>"+c.Query("q")+"</p>")) // expect-finding: go.xss  covers: gin
}

func ginWriter(c *gin.Context) {
	c.Writer.Write([]byte("<p>" + c.Query("q") + "</p>")) // expect-finding: go.xss
	c.Writer.WriteString(c.Query("q")) // expect-finding: go.xss
}

// Hardened: JSON content type, escaped writer output, constant HTML, and a
// strings.Builder / bufio writer is not a response.
func ginSafe(c *gin.Context, sb *strings.Builder, bw *bufio.ReadWriter) {
	c.Data(http.StatusOK, "application/json", []byte(c.Query("q")))
	c.Data(http.StatusOK, "text/html", []byte("<p>ok</p>"))
	c.Writer.WriteString(html.EscapeString(c.Query("q")))
	sb.WriteString(c.Query("q"))
	bw.Writer.WriteString(c.Query("q"))
}

// Depth parity phase 2: echo raw HTML output.
func echoHTML(c echo.Context) error {
	return c.HTML(http.StatusOK, "<p>"+c.QueryParam("q")+"</p>") // expect-finding: go.xss  covers: echo
}

func echoHTMLBlob(c echo.Context) error {
	return c.HTMLBlob(http.StatusOK, []byte(c.QueryParam("q"))) // expect-finding: go.xss
}

// Hardened: escaped echo output; gin's c.HTML renders a named, auto-escaping template.
func echoSafe(c echo.Context) error {
	return c.HTML(http.StatusOK, "<p>"+html.EscapeString(c.QueryParam("q"))+"</p>")
}

func ginTemplate(c *gin.Context) {
	c.HTML(http.StatusOK, "index.tmpl", gin.H{"q": c.Query("q")})
}
