class GraphqlInjection {
    fun query(request: javax.servlet.http.HttpServletRequest, graphQL: GraphQL) {
        val id = request.getParameter("id")
        graphQL.execute("{ user(id: \"" + id + "\") { name } }") // expect-finding: kt.graphql-injection covers: graphql-java
    }

    // Hardened: a constant document (user data goes in variables).
    fun querySafe(graphQL: GraphQL) {
        graphQL.execute("query(\$id: ID!) { user(id: \$id) { name } }")
    }
}

interface GraphQL { fun execute(q: String): Any }
