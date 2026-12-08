function run(req: any, schema: any) {
  return graphql(schema, "{ user(id: \"" + req.query.id + "\") { name } }"); // expect-finding: js.graphql-injection covers: graphql-js
}
// Hardened: fixed document, user data as variables.
function withVariables(req: any, schema: any) {
  return graphql({ schema, source: "query($id: ID!) { user(id: $id) { name } }", variableValues: { id: req.query.id } });
}

// Depth parity: graphql-request sends a document built from request data.
function gqlRequest(req: any) {
  return request("https://api.example.com/graphql", "{ user(id: \"" + req.query.id + "\") { name } }"); // expect-finding: js.graphql-injection covers: graphql-request
}
function gqlClient(req: any, graphQLClient: any) {
  return graphQLClient.request(`{ order(id: "${req.body.id}") { total } }`); // expect-finding: js.graphql-injection covers: graphql-request
}
// Hardened: constant document, request data as variables; a non-GraphQL request().
function gqlSafe(req: any, graphQLClient: any, client: any) {
  request("https://api.example.com/graphql", "query($id: ID!) { user(id: $id) { name } }", { id: req.query.id });
  client.request({ url: "/api/items", params: { q: req.query.q } });
  return graphQLClient.request("query($id: ID!) { order(id: $id) { total } }", { id: req.body.id });
}
