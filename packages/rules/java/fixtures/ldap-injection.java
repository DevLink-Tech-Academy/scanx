import javax.servlet.http.*;

class LdapInjection {
  void find(@RequestParam("u") String user, javax.naming.directory.DirContext ctx) throws Exception {
    ctx.search("ou=users", "(uid=" + user + ")", null); // expect-finding: java.ldap-injection  covers: JNDI DirContext
  }
  // Hardened: encoded filter value.
  void findSafe(@RequestParam("u") String user, javax.naming.directory.DirContext ctx) throws Exception {
    ctx.search("ou=users", "(uid=" + LdapEncoder.filterEncode(user) + ")", null);
  }
  // Depth: Spring LDAP.
  void spring(@RequestParam("u") String user, LdapTemplate ldapTemplate, Object mapper) {
    ldapTemplate.search("ou=users", "(uid=" + user + ")", mapper); // expect-finding: java.ldap-injection  covers: Spring LDAP
  }
  void springSafe(@RequestParam("u") String user, LdapTemplate ldapTemplate, Object mapper) {
    ldapTemplate.search("ou=users", "(uid=" + LdapEncoder.filterEncode(user) + ")", mapper);
  }
  // Depth: UnboundID LDAP SDK with a request-built filter string.
  void unboundid(@RequestParam("u") String user, com.unboundid.ldap.sdk.LDAPConnection connection) throws Exception {
    connection.search("ou=users", SearchScope.SUB, "(uid=" + user + ")"); // expect-finding: java.ldap-injection  covers: UnboundID LDAP SDK
    connection.search("ou=users", SearchScope.SUB, Filter.create("(uid=" + user + ")")); // expect-finding: java.ldap-injection
  }
  // Hardened: escaped value, and a typed equality filter.
  void unboundidSafe(@RequestParam("u") String user, com.unboundid.ldap.sdk.LDAPConnection connection) throws Exception {
    connection.search("ou=users", SearchScope.SUB, "(uid=" + Filter.encodeValue(user) + ")");
    connection.search("ou=users", SearchScope.SUB, Filter.createEqualityFilter("uid", user));
  }
}
