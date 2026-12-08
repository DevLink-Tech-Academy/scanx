package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

func unzip(r *zip.Reader, dest string) {
	for _, f := range r.File {
		rc, _ := f.Open()
		defer rc.Close()
		fpath := filepath.Join(dest, f.Name) // expect-finding: go.zip-slip  covers: archive/zip
		os.Create(fpath) // expect-finding: go.zip-slip
	}
}

// Hardened: containment check.
func unzipSafe(r *zip.Reader, dest string) {
	for _, f := range r.File {
		fpath := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(fpath, filepath.Clean(dest)+string(os.PathSeparator)) {
			continue
		}
		rc, _ := f.Open()
		defer rc.Close()
		os.Create(fpath)
	}
}

// Not zip slip: a directory listing and a struct field (no archive in the function).
func cleanDir(dir string) {
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		os.Remove(filepath.Join(dir, f.Name()))
	}
}

type Item struct{ Name string }

func save(root string, file Item) {
	os.Create(filepath.Join(root, file.Name))
}

// Depth parity: archive/tar.
func untar(src io.Reader, dest string) {
	tr := tar.NewReader(src)
	for {
		header, err := tr.Next()
		if err != nil {
			return
		}
		os.Create(filepath.Join(dest, header.Name)) // expect-finding: go.zip-slip  covers: archive/tar
	}
}
