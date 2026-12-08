import javax.servlet.http.*;

class GraphqlInjection {
  void run(@RequestParam("id") String id, GraphQL graphQL) {
    graphQL.execute("{ user(id: \"" + id + "\") { name } }"); // expect-finding: java.graphql-injection  covers: graphql-java
  }
  // Hardened: constant document.
  void fixed(GraphQL graphQL) {
    graphQL.execute("{ me { name } }");
  }
  // Depth: Spring GraphQL client with a request-built document.
  void client(@RequestParam("id") String id, org.springframework.graphql.client.HttpGraphQlClient graphQlClient) {
    graphQlClient.document("{ user(id: \"" + id + "\") { name } }").retrieve("user"); // expect-finding: java.graphql-injection  covers: Spring GraphQL client
    HttpGraphQlClient.create(webClient).document("{ user(id: \"" + id + "\") { name } }").execute(); // expect-finding: java.graphql-injection
  }
  // Hardened: constant document, user data passed as a variable.
  void clientSafe(@RequestParam("id") String id, org.springframework.graphql.client.HttpGraphQlClient graphQlClient) {
    graphQlClient.document("query($id: ID!) { user(id: $id) { name } }").variable("id", id).retrieve("user");
  }
}
