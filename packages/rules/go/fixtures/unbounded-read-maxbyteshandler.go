// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration, *.mass-assignment (adjudicates only unbounded-read)
package fixtures

// Final review M5: http.MaxBytesHandler wraps the whole handler tree with a body
// limit, so the handler below is not reported.
import (
	"encoding/json"
	"io"
	"net/http"
)

func serve(mux *http.ServeMux) {
	mux.HandleFunc("/items", createItemBounded)
	http.ListenAndServe(":8080", http.MaxBytesHandler(mux, 1<<20))
}

func createItemBounded(w http.ResponseWriter, r *http.Request) {
	var v map[string]any
	json.NewDecoder(r.Body).Decode(&v)
	io.ReadAll(r.Body)
}
