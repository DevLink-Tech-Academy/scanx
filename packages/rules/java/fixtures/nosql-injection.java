import javax.servlet.http.*;

class NoSqlInjection {
  void query(@RequestParam("q") String q, MongoTemplate mongo) {
    mongo.find(new BasicQuery("{ name: '" + q + "' }"), User.class); // expect-finding: java.nosql-injection  covers: Spring Data MongoDB
  }
  // Hardened: criteria API with a bound value.
  void criteria(@RequestParam("q") String q, MongoTemplate mongo) {
    mongo.find(Query.query(Criteria.where("name").is(q)), User.class);
  }
  // Depth: the MongoDB Java driver parsing a request-built filter.
  void driver(@RequestParam("f") String f, com.mongodb.client.MongoCollection<org.bson.Document> users) {
    users.find(Document.parse(f)); // expect-finding: java.nosql-injection  covers: MongoDB Java driver
  }
  // Hardened: a typed filter builder.
  void driverSafe(@RequestParam("f") String f, com.mongodb.client.MongoCollection<org.bson.Document> users) {
    users.find(Filters.eq("name", f));
  }
  // Depth: Elasticsearch query-string / wrapper queries and low-level JSON bodies.
  void elastic(@RequestParam("q") String q, org.elasticsearch.client.RestHighLevelClient client) {
    SearchSourceBuilder src = new SearchSourceBuilder().query(QueryBuilders.queryStringQuery(q)); // expect-finding: java.nosql-injection  covers: Elasticsearch
    SearchSourceBuilder wrapped = new SearchSourceBuilder().query(QueryBuilders.wrapperQuery("{\"match\":{\"name\":\"" + q + "\"}}")); // expect-finding: java.nosql-injection
  }
  void elasticLowLevel(@RequestParam("q") String q, org.elasticsearch.client.RestClient restClient) throws Exception {
    org.elasticsearch.client.Request esRequest = new org.elasticsearch.client.Request("GET", "/users/_search");
    esRequest.setJsonEntity("{\"query\":{\"match\":{\"name\":\"" + q + "\"}}}"); // expect-finding: java.nosql-injection
    restClient.performRequest(esRequest);
  }
  // Hardened: typed match query and a constant JSON body.
  void elasticSafe(@RequestParam("q") String q, org.elasticsearch.client.RestClient restClient) throws Exception {
    SearchSourceBuilder src = new SearchSourceBuilder().query(QueryBuilders.matchQuery("name", q));
    SearchSourceBuilder fixed = new SearchSourceBuilder().query(QueryBuilders.queryStringQuery("status:active"));
    org.elasticsearch.client.Request esRequest = new org.elasticsearch.client.Request("GET", "/users/_search");
    esRequest.setJsonEntity("{\"query\":{\"match_all\":{}}}");
    restClient.performRequest(esRequest);
  }
  // Depth: Cassandra DataStax driver with request-built CQL.
  void cassandra(@RequestParam("name") String name, com.datastax.oss.driver.api.core.CqlSession session) {
    session.execute(SimpleStatement.newInstance("SELECT * FROM users WHERE name = '" + name + "'")); // expect-finding: java.nosql-injection  covers: Cassandra DataStax driver
    session.execute(SimpleStatement.builder("DELETE FROM users WHERE name = '" + name + "'").build()); // expect-finding: java.nosql-injection
  }
  void cassandraDirect(@RequestParam("name") String name, com.datastax.oss.driver.api.core.CqlSession cqlSession) {
    cqlSession.execute("SELECT * FROM users WHERE name = '" + name + "'", 1); // expect-finding: java.nosql-injection
  }
  void cassandraSession(@RequestParam("name") String name, com.datastax.oss.driver.api.core.CqlSession session) {
    session.execute("SELECT * FROM users WHERE name = '" + name + "'"); // expect-finding: java.nosql-injection
  }
  // Hardened: a prepared statement bound with the value, and a builder with positional values.
  void cassandraPrepared(@RequestParam("name") String name, com.datastax.oss.driver.api.core.CqlSession session) {
    PreparedStatement prepared = session.prepare("SELECT * FROM users WHERE name = ?");
    session.execute(prepared.bind(name));
    session.execute(SimpleStatement.builder("SELECT * FROM users WHERE name = ?").addPositionalValue(name).build());
  }
  // Hardened: bound values in a constant CQL statement.
  void cassandraSafe(@RequestParam("name") String name, com.datastax.oss.driver.api.core.CqlSession session) {
    session.execute(SimpleStatement.newInstance("SELECT * FROM users WHERE name = ?", name));
    session.execute("SELECT * FROM users WHERE name = ?", name);
  }
}
