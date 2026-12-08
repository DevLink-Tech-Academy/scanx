class HardcodedCredential {
  private static final String API_KEY = "ak_live_12345678"; // expect-finding: java.hardcoded-credential  covers: String constants
  private String dbPassword = "hunter2hunter2"; // expect-finding: java.hardcoded-credential

  void connect(java.sql.Connection c, javax.sql.DataSource ds) throws Exception {
    String password = "Sup3rS3cret!"; // expect-finding: java.hardcoded-credential
    java.sql.DriverManager.getConnection("jdbc:mysql://db/app", "app", "Sup3rS3cret!"); // expect-finding: java.hardcoded-credential  covers: JDBC DriverManager
  }

  void configure(Settings s) {
    s.setPassword("Sup3rS3cret!"); // expect-finding: java.hardcoded-credential  covers: credential setters
  }

  // Hardened.
  private static final String PASSWORD_PARAM = "password";
  private final String secret = System.getenv("APP_SECRET");

  // Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
  // placeholder shape, plus "not supplied / provided / set") are not credentials.
  private static final String DEFAULT_API_KEY = "notsupplied";
  private String smtpPassword = "not_provided";
  private static final String API_TOKEN = "NOT_SET";
  private String adminPassword = "changeme";
  private String stripeApiKey = "your_api_key";
  private String appSecret = "<secret>";
  private String vaultToken = "${TOKEN}";
  private String jwtSecret = "xxxxxxxx";
  private String sessionSecret = "example-session-secret";
  private String ldapPassword = "%LDAP_PASSWORD%";
  // A real value that merely starts with a placeholder word still counts.
  private String backupPassword = "notsupplied42!"; // expect-finding: java.hardcoded-credential
}
class Settings { void setPassword(String p) {} }
