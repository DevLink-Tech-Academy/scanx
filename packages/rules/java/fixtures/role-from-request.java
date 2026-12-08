import javax.servlet.http.HttpServletRequest;

class RoleFromRequest {
  void promote(HttpServletRequest request, Account a) {
    a.setRole(request.getParameter("role")); // expect-finding: java.role-from-request  covers: Servlet API
  }
  // Hardened.
  void promoteSafe(HttpServletRequest request, Account a) {
    a.setRole("member");
    a.setNickname(request.getParameter("nick"));
  }
}
class Account { void setRole(String r) {} void setNickname(String n) {} }

// Depth: Spring-bound handler parameters.
class RoleFromSpring {
  AccountRepository accounts;
  void promote(@RequestParam("role") String role, Account a) {
    a.setRole(role); // expect-finding: java.role-from-request  covers: Spring MVC
  }
  void update(@RequestBody AccountForm form, Account a) {
    a.setAdmin(form.isAdmin()); // expect-finding: java.role-from-request  covers: Spring MVC
  }
  // A request-chosen boolean or comparison is still a request-chosen privilege (scalar-taint).
  void toggle(@RequestParam("admin") boolean admin, @RequestParam("role") String role, Account a) {
    a.setAdmin(admin); // expect-finding: java.role-from-request
    a.setAdmin("admin".equals(role)); // expect-finding: java.role-from-request
  }
  // Hardened: the role comes from server-side policy, the request only picks the account.
  void promoteSafe(@PathVariable("id") long id, @RequestParam("nick") String nick) {
    Account a = accounts.findById(id);
    a.setRole(Policy.defaultRole());
    a.setNickname(nick);
  }
}

// Privilege semantics: a role on a user-like object or an authority is the finding; a
// business "role" (a contact's job title, a meeting participant's part) is not.
class RoleSemantics {
  void business(@RequestParam("role") String role, @RequestParam("level") String level, VendorContact contact, FolderShare share) {
    contact.role = role;
    contact.setRole(role);
    share.setAccessLevel(level);
  }
  void privileges(@RequestParam("role") String role, UserAccount user, java.util.List<GrantedAuthority> granted) {
    user.setRole(role); // expect-finding: java.role-from-request
    granted.add(new SimpleGrantedAuthority(role)); // expect-finding: java.role-from-request
    UserDetails d = User.withUsername("x").password("p").roles(role).build(); // expect-finding: java.role-from-request
  }
}
class VendorContact { String role; void setRole(String r) { this.role = r; } }
class FolderShare { void setAccessLevel(String l) {} }
class UserAccount {
  String role;
  void grant(@RequestParam("role") String r) {
    this.role = r; // expect-finding: java.role-from-request
  }
  void setRole(String r) {}
}
