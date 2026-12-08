// web/handler.go — source here, sink in store/store.go (cross-file)
package web

import (
	"net/http"

	"vulngo/store"
)

func Lookup(w http.ResponseWriter, r *http.Request, s *store.Store) {
	id := r.URL.Query().Get("id")
	s.FindById(id) // taint crosses into store.FindById
}
