package fixtures

import (
	"net/http"
	"os"
	"path/filepath"
)

func saveUpload(r *http.Request) {
	_, header, _ := r.FormFile("doc")
	os.Create(filepath.Join("/srv/uploads", header.Filename)) // expect-finding: go.file-upload-path  covers: net/http
}

// Hardened: Base strips client-supplied directories.
func saveUploadSafe(r *http.Request) {
	_, header, _ := r.FormFile("doc")
	os.Create(filepath.Join("/srv/uploads", filepath.Base(header.Filename)))
}

// Depth parity phase 3: gin saves the upload under its client-supplied name.
func ginUpload(c *gin.Context) {
	file, _ := c.FormFile("doc")
	c.SaveUploadedFile(file, "/srv/uploads/"+file.Filename) // expect-finding: go.file-upload-path  covers: gin
}

// Hardened: basename of the client name, or a server-generated name.
func ginUploadSafe(c *gin.Context) {
	file, _ := c.FormFile("doc")
	c.SaveUploadedFile(file, filepath.Join("/srv/uploads", filepath.Base(file.Filename)))
	c.SaveUploadedFile(file, "/srv/uploads/"+uuid.NewString())
}
