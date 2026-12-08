package fixtures

import (
	"net/http"
	"os"
)

func createIt(r *http.Request) {
	os.Create("/srv/out/" + r.FormValue("name")) // expect-finding: go.file-write  covers: os
}

func writeIt(r *http.Request) {
	os.WriteFile(r.FormValue("dest"), []byte("x"), 0600) // expect-finding: go.file-write
}

func openFileIt(r *http.Request) {
	os.OpenFile(r.URL.Query().Get("p"), os.O_WRONLY, 0600) // expect-finding: go.file-write
}

// Hardened: tainted content, fixed path.
func contentOnly(r *http.Request) {
	os.WriteFile("/srv/out/report.txt", []byte(r.FormValue("body")), 0600)
}

// Depth parity: io/ioutil.
func writeLegacy(r *http.Request) {
	ioutil.WriteFile(r.FormValue("dest"), []byte("x"), 0600) // expect-finding: go.file-write  covers: io/ioutil
}

// Hardened: Base under a fixed directory.
func writeLegacySafe(r *http.Request) {
	ioutil.WriteFile(filepath.Join("/srv/out", filepath.Base(r.FormValue("dest"))), []byte("x"), 0600)
}

// Depth parity phase 3: gin saves an upload to a request-chosen destination.
func ginSaveTo(c *gin.Context) {
	file, _ := c.FormFile("doc")
	c.SaveUploadedFile(file, c.PostForm("dest")) // expect-finding: go.file-write  covers: gin
}

// Hardened: fixed destination, or the basename of the requested name.
func ginSaveToSafe(c *gin.Context) {
	file, _ := c.FormFile("doc")
	c.SaveUploadedFile(file, "/srv/uploads/latest.bin")
	c.SaveUploadedFile(file, filepath.Join("/srv/uploads", filepath.Base(c.PostForm("dest"))))
}
