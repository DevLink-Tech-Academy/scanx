package fixtures

import (
	"net/http"

	"github.com/machinebox/graphql"
)

func query(r *http.Request) *graphql.Request {
	return graphql.NewRequest("{ user(name: \"" + r.FormValue("name") + "\") { id } }") // expect-finding: go.graphql-injection  covers: machinebox/graphql
}

// Hardened: constant document, user data as a variable.
func querySafe(r *http.Request) *graphql.Request {
	req := graphql.NewRequest("query($n: String) { user(name: $n) { id } }")
	req.Var("n", r.FormValue("name"))
	return req
}

// Depth parity: hasura/go-graphql-client raw execution.
func queryRaw(r *http.Request, client *gqlclient.Client) {
	client.ExecRaw(r.Context(), "{ user(name: \""+r.FormValue("name")+"\") { id } }", nil) // expect-finding: go.graphql-injection  covers: hasura/go-graphql-client
}

// Hardened: constant document, user data as a variable.
func queryRawSafe(r *http.Request, client *gqlclient.Client) {
	client.ExecRaw(r.Context(), "query($n: String) { user(name: $n) { id } }", map[string]any{"n": r.FormValue("name")})
}

// Depth parity: graphql-go executes a request string.
func queryGraphqlGo(r *http.Request, schema graphql.Schema) {
	graphql.Do(graphql.Params{Schema: schema, RequestString: "{ user(name: \"" + r.FormValue("name") + "\") { id } }"}) // expect-finding: go.graphql-injection  covers: graphql-go
}

// Hardened: constant document, user data as a variable.
func queryGraphqlGoSafe(r *http.Request, schema graphql.Schema) {
	graphql.Do(graphql.Params{Schema: schema, RequestString: "query($n: String) { user(name: $n) { id } }", VariableValues: map[string]interface{}{"n": r.FormValue("name")}})
}
