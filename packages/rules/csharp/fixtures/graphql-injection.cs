namespace Fixtures
{
    public class Gql
    {
        public GraphQLRequest Build()
        {
            string name = Request.QueryString["name"];
            return new GraphQLRequest("{ user(name: \"" + name + "\") { id } }"); // expect-finding: cs.graphql-injection covers: GraphQL.Client
        }

        public GraphQLRequest BuildInit()
        {
            string name = Request.QueryString["name"];
            return new GraphQLRequest { Query = "{ user(name: \"" + name + "\") { id } }", Variables = null }; // expect-finding: cs.graphql-injection covers: GraphQL.Client
        }

        // HotChocolate: a request-built document executed in-process.
        public async Task<IExecutionResult> HotChocolate(IRequestExecutor executor)
        {
            string name = Request.QueryString["name"];
            await executor.ExecuteAsync("{ user(name: \"" + name + "\") { id } }"); // expect-finding: cs.graphql-injection covers: HotChocolate
            var request = QueryRequestBuilder.New().SetQuery($"{{ user(name: \"{name}\") {{ id }} }}").Create(); // expect-finding: cs.graphql-injection covers: HotChocolate
            return await executor.ExecuteAsync(request);
        }

        // Hardened: HotChocolate with a constant document; the value travels as a variable.
        public async Task<IExecutionResult> HotChocolateSafe(IRequestExecutor executor)
        {
            string name = Request.QueryString["name"];
            var request = QueryRequestBuilder.New()
                .SetQuery("query($n: String) { user(name: $n) { id } }")
                .SetVariableValue("n", name)
                .Create();
            return await executor.ExecuteAsync(request);
        }

        // Not injection: a GraphQL endpoint executing the client's own document as sent.
        public async Task<IExecutionResult> HotChocolateEndpoint(IRequestExecutor executor, GraphQlBody body)
        {
            string query = Request.Form["query"];
            await executor.ExecuteAsync(query);
            return await executor.ExecuteAsync(QueryRequestBuilder.New().SetQuery(query).Create());
        }

        // GraphQL.NET: the document is set inside the options lambda.
        public async Task<ExecutionResult> GraphQlNet(IDocumentExecuter documentExecuter, ISchema schema)
        {
            string name = Request.QueryString["name"];
            return await documentExecuter.ExecuteAsync(o => { o.Schema = schema; o.Query = "{ user(name: \"" + name + "\") { id } }"; }); // expect-finding: cs.graphql-injection covers: GraphQL.NET
        }

        // Hardened: GraphQL.NET with a constant document; the value travels as a variable.
        public async Task<ExecutionResult> GraphQlNetSafe(IDocumentExecuter documentExecuter, ISchema schema)
        {
            string name = Request.QueryString["name"];
            return await documentExecuter.ExecuteAsync(o =>
            {
                o.Schema = schema;
                o.Query = "query($n: String) { user(name: $n) { id } }";
                o.Variables = new Inputs(new Dictionary<string, object?> { ["n"] = name });
            });
        }

        // Hardened: constant document, user data as a variable.
        public GraphQLRequest BuildSafe()
        {
            string name = Request.QueryString["name"];
            return new GraphQLRequest("query($n: String) { user(name: $n) { id } }", new { n = name });
        }
    }
}
