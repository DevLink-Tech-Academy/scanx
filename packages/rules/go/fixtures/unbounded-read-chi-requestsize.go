// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration, *.mass-assignment (adjudicates only unbounded-read)
package fixtures

// Final review M5: chi's middleware.RequestSize bounds every request body of the
// router (a MaxBytesReader per request), so the handlers below are not reported.
import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestSize(1 << 20))
	r.Post("/items", createItem)
	return r
}

func createItem(w http.ResponseWriter, r *http.Request) {
	var v map[string]any
	json.NewDecoder(r.Body).Decode(&v)
	io.ReadAll(r.Body)
}
