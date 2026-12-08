package fixtures

import (
	"net/http"
	"os/exec"
)

func shellInjectionVulnerable(r *http.Request) {
	line := r.URL.Query().Get("line")
	exec.Command("sh", "-c", line) // expect-finding: go.shell-injection  covers: os/exec
}

// Hardened: the same user-controlled value, passed as a direct argument
// instead of through a shell interpreter — nothing can be re-parsed as a
// shell metacharacter.
func shellInjectionSafe(r *http.Request) {
	arg := r.FormValue("arg")
	exec.Command("echo", arg)
}
