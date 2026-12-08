package fixtures

import (
	"net/http"

	"github.com/dop251/goja"
)

func run(r *http.Request) {
	vm := goja.New()
	vm.RunString(r.FormValue("js")) // expect-finding: go.code-injection  covers: goja
}

// Hardened: constant script; and a non-interpreter Run / Eval is not a sink
// (receiver names that merely contain vm / engine / runtime, final review I1).
func runSafe(r *http.Request, suite Suite, vmManager Mgr, searchEngine Search, containerRuntime Rt) {
	vm := goja.New()
	vm.RunString("1 + 1")
	suite.Run(r.FormValue("name"))
	vmManager.Run(r.FormValue("vm"))
	searchEngine.Eval(r.FormValue("q"))
	containerRuntime.Run(r.FormValue("image"))
}

// Depth parity: otto and yaegi interpreters.
func runOtto(r *http.Request) {
	vm := otto.New()
	vm.Run(r.FormValue("js")) // expect-finding: go.code-injection  covers: otto
}

func runYaegi(r *http.Request) {
	interpreter := interp.New(interp.Options{})
	interpreter.Eval(r.FormValue("src")) // expect-finding: go.code-injection  covers: yaegi
}

// Hardened: constant source.
func runYaegiSafe() {
	interpreter := interp.New(interp.Options{})
	interpreter.Eval("1 + 1")
}

// Depth parity: gopher-lua.
func runLua(r *http.Request) {
	L := lua.NewState()
	defer L.Close()
	L.DoString(r.FormValue("script")) // expect-finding: go.code-injection  covers: gopher-lua
}

func runLuaFile(r *http.Request) {
	L := lua.NewState()
	L.DoFile(r.FormValue("path")) // expect-finding: go.code-injection
}

func loadLua(r *http.Request) {
	L := lua.NewState()
	L.LoadString(r.FormValue("script")) // expect-finding: go.code-injection
}

// Hardened: constant script; the user value is pushed as a Lua global, not code.
func runLuaSafe(r *http.Request) {
	L := lua.NewState()
	L.SetGlobal("name", lua.LString(r.FormValue("name")))
	L.DoString("print(name)")
	L.DoFile("scripts/init.lua")
}
