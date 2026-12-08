package fixtures

import (
	"net/http"
	"os"
	"path/filepath"
)

func readIt(r *http.Request) {
	os.ReadFile(filepath.Join("/srv/data", r.FormValue("f"))) // expect-finding: go.path-traversal  covers: os
}

func openIt(r *http.Request) {
	os.Open("/srv/data/" + r.URL.Query().Get("name")) // expect-finding: go.path-traversal
}

func serveIt(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, r.URL.Query().Get("p")) // expect-finding: go.path-traversal  covers: net/http
}

func removeIt(r *http.Request) {
	os.RemoveAll(r.FormValue("dir")) // expect-finding: go.path-traversal
}

// Hardened: Base strips directories.
func readSafe(r *http.Request) {
	os.ReadFile(filepath.Join("/srv/data", filepath.Base(r.FormValue("f"))))
}

// Depth parity: io/ioutil.
func readLegacy(r *http.Request) {
	ioutil.ReadFile("/srv/data/" + r.FormValue("f")) // expect-finding: go.path-traversal  covers: io/ioutil
}

// Depth parity phase 3: gin serves a request-chosen file.
func ginDownload(c *gin.Context) {
	c.File("/srv/data/" + c.Query("f")) // expect-finding: go.path-traversal  covers: gin
}

func ginAttachment(c *gin.Context) {
	c.FileAttachment(filepath.Join("/srv/data", c.Param("name")), "report.pdf") // expect-finding: go.path-traversal
}

// Hardened: fixed path, basename, and an ordinary File method on another receiver.
func ginDownloadSafe(c *gin.Context) {
	c.File("/srv/data/terms.pdf")
	c.FileAttachment(filepath.Join("/srv/data", filepath.Base(c.Param("name"))), c.Param("name"))
	bundle.File(c.Query("f"))
}

// Depth parity phase 3: echo serves a request-chosen file.
func echoDownload(c echo.Context) error {
	return c.File("/srv/data/" + c.QueryParam("f")) // expect-finding: go.path-traversal  covers: echo
}

func echoAttachment(c echo.Context) error {
	return c.Attachment(c.Param("path"), "report.pdf") // expect-finding: go.path-traversal
}

func echoInline(c echo.Context) error {
	return c.Inline("/srv/data/"+c.FormValue("f"), "view.pdf") // expect-finding: go.path-traversal
}

// Hardened: basename under a fixed directory; the download name alone is request data.
func echoDownloadSafe(c echo.Context) error {
	c.Inline(filepath.Join("/srv/data", filepath.Base(c.FormValue("f"))), "view.pdf")
	return c.Attachment("/srv/data/report.pdf", c.QueryParam("name"))
}
