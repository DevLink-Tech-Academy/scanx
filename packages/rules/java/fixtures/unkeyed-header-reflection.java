class HeaderReflection {
  void link(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {
    String host = request.getHeader("X-Forwarded-Host");
    response.sendRedirect("https://" + host + "/home"); // expect-finding: java.unkeyed-header-reflection expect-finding: java.open-redirect  covers: Servlet API
  }
  // Hardened: a configured origin.
  void linkSafe(javax.servlet.http.HttpServletResponse response, String configuredHost) throws Exception {
    response.sendRedirect("https://" + configuredHost + "/home");
  }
}
