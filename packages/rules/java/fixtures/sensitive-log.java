class SensitiveLog {
  void login(javax.servlet.http.HttpServletRequest request, org.slf4j.Logger log) {
    log.info("login {} {}", request.getParameter("user"), request.getParameter("password")); // expect-finding: java.sensitive-log  covers: SLF4J
  }
  // Hardened: non-sensitive field.
  void loginSafe(javax.servlet.http.HttpServletRequest request, org.slf4j.Logger log) {
    log.info("login {}", request.getParameter("user"));
  }

  // Plan 12 Task 12: a getter named like a secret reaches a log; masked is fine.
  void audit(User user, org.slf4j.Logger log) {
    log.info("user {} ssn {}", user.getEmail(), user.getSsn()); // expect-finding: java.sensitive-log
    log.info("card {}", mask(user.getCardNumber()));
  }
  // Depth: other logging APIs.
  void log4j(javax.servlet.http.HttpServletRequest request, org.apache.logging.log4j.Logger LOGGER) {
    LOGGER.error("reset {}", request.getParameter("token")); // expect-finding: java.sensitive-log  covers: Log4j 2
  }
  void jul(javax.servlet.http.HttpServletRequest request, java.util.logging.Logger logger) {
    logger.info("secret " + request.getParameter("secret")); // expect-finding: java.sensitive-log  covers: java.util.logging
  }
  void console(javax.servlet.http.HttpServletRequest request) {
    System.out.println("pwd " + request.getParameter("pwd")); // expect-finding: java.sensitive-log  covers: System.out
  }
  void consoleSafe(javax.servlet.http.HttpServletRequest request) {
    System.out.println("user " + request.getParameter("user"));
  }
}
