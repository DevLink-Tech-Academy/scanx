package fixtures

import (
	"net/http"

	"github.com/Knetic/govaluate"
)

func eval(r *http.Request) (*govaluate.EvaluableExpression, error) {
	return govaluate.NewEvaluableExpression(r.FormValue("expr")) // expect-finding: go.el-injection  covers: govaluate
}

// Hardened: constant expression, user data as a parameter.
func evalSafe() (*govaluate.EvaluableExpression, error) {
	return govaluate.NewEvaluableExpression("price * qty")
}

// Depth parity: expr-lang/expr.
func evalExpr(r *http.Request) {
	expr.Compile(r.FormValue("rule")) // expect-finding: go.el-injection  covers: expr
}

// Hardened: constant program, user data in the environment.
func evalExprSafe(r *http.Request) {
	expr.Compile("price * qty")
}

// Depth parity: cel-go.
func evalCel(r *http.Request, env *cel.Env) {
	env.Compile(r.FormValue("rule")) // expect-finding: go.el-injection  covers: cel-go
}

func parseCel(r *http.Request, env *cel.Env) {
	env.Parse("request.size > " + r.FormValue("n")) // expect-finding: go.el-injection
}

// Hardened: constant CEL program, user data as an activation value;
// url.Parse / regexp.Compile of request data are not CEL.
func evalCelSafe(r *http.Request, env *cel.Env) {
	ast, _ := env.Compile("request.size > limit")
	prg, _ := env.Program(ast)
	prg.Eval(map[string]any{"limit": r.FormValue("n")})
	url.Parse(r.FormValue("next"))
}
