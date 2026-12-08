// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
import java.sql.DriverManager;
import javax.servlet.http.HttpServletRequest;

class ConnectionStrings {
  void vulnerable(HttpServletRequest request) throws Exception {
    String host = request.getParameter("host");
    DriverManager.getConnection("jdbc:postgresql://" + host + "/app", "u", "p"); // expect-finding: java.connection-string-injection  covers: JDBC DriverManager
  }
  // Hardened: the URL comes from the environment.
  void safe() throws Exception {
    DriverManager.getConnection(System.getenv("JDBC_URL"), "u", "p");
  }
  // Depth: pool / DataSource URL setters.
  void hikari(HttpServletRequest request, com.zaxxer.hikari.HikariConfig config) {
    config.setJdbcUrl(request.getParameter("url")); // expect-finding: java.connection-string-injection  covers: HikariCP
  }
  void dbcp(HttpServletRequest request, org.apache.commons.dbcp2.BasicDataSource ds) {
    ds.setUrl("jdbc:mysql://" + request.getParameter("host") + "/app"); // expect-finding: java.connection-string-injection  covers: Apache Commons DBCP
  }
  // Hardened: the pool URL comes from the environment.
  void hikariSafe(com.zaxxer.hikari.HikariConfig config) {
    config.setJdbcUrl(System.getenv("JDBC_URL"));
  }
  // Depth: MongoDB Java driver with a request-built connection URI.
  void mongo(HttpServletRequest request) {
    MongoClients.create("mongodb://" + request.getParameter("host") + ":27017/app"); // expect-finding: java.connection-string-injection  covers: MongoDB Java driver
  }
  void mongoConnectionString(HttpServletRequest request) {
    com.mongodb.ConnectionString cs = new ConnectionString(request.getParameter("uri")); // expect-finding: java.connection-string-injection
  }
  // Hardened: the Mongo URI comes from the environment.
  void mongoSafe() {
    MongoClients.create(System.getenv("MONGO_URI"));
    new ConnectionString(System.getenv("MONGO_URI"));
  }
}
