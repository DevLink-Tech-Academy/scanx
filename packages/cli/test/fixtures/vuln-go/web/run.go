// web/run.go — intra flow
package web

import (
	"net/http"
	"os/exec"
)

func Run(w http.ResponseWriter, r *http.Request) {
	line := r.FormValue("line")
	exec.Command("sh", "-c", line) // seeded: go.shell-injection
}
