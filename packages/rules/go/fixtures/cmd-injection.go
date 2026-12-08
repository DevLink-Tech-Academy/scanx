package fixtures

import (
	"net/http"
	"os/exec"
)

func cmdInjectionVulnerable(r *http.Request) {
	userCmd := r.FormValue("cmd")
	exec.Command(userCmd) // expect-finding: go.cmd-injection  covers: os/exec
}

// Hardened: the command and its arguments are fixed literals, so no
// user-controlled value ever reaches the $DATA position.
func cmdInjectionSafe() {
	exec.Command("ls", "-l")
}

// Depth parity: exec.CommandContext and its shell form.
func cmdContextVulnerable(r *http.Request) {
	exec.CommandContext(r.Context(), r.FormValue("cmd")) // expect-finding: go.cmd-injection  covers: os/exec CommandContext
}

func cmdContextShellVulnerable(r *http.Request) {
	exec.CommandContext(r.Context(), "sh", "-c", r.FormValue("line")) // expect-finding: go.shell-injection
}

// Hardened: fixed program; the user value is one argument, never a shell line.
func cmdContextSafe(r *http.Request) {
	exec.CommandContext(r.Context(), "ls", "-l", r.FormValue("dir"))
}

// Depth parity: os.StartProcess / syscall.Exec / syscall.ForkExec.
func startProcessVulnerable(r *http.Request) {
	os.StartProcess(r.FormValue("prog"), []string{"prog"}, &os.ProcAttr{}) // expect-finding: go.cmd-injection  covers: os.StartProcess / syscall.Exec
}

func syscallExecVulnerable(r *http.Request) {
	syscall.Exec(r.FormValue("prog"), []string{"prog"}, os.Environ()) // expect-finding: go.cmd-injection
}

func forkExecVulnerable(r *http.Request) {
	syscall.ForkExec(r.FormValue("prog"), nil, nil) // expect-finding: go.cmd-injection
}

func startProcessShellVulnerable(r *http.Request) {
	os.StartProcess("/bin/sh", []string{"sh", "-c", r.FormValue("line")}, &os.ProcAttr{}) // expect-finding: go.shell-injection
}

// Hardened: fixed program path; the user value is a plain argv entry.
func startProcessSafe(r *http.Request) {
	os.StartProcess("/bin/ls", []string{"ls", r.FormValue("dir")}, &os.ProcAttr{})
	syscall.Exec("/bin/ls", []string{"ls", r.FormValue("dir")}, os.Environ())
}
