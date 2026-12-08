// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
@RequestMapping("/api")
class SessionFixation {
  @PostMapping("/login") // expect-finding: java.session-fixation  covers: Spring MVC
  public String login(javax.servlet.http.HttpServletRequest request) {
    request.getSession().setAttribute("user", request.getParameter("u"));
    return "";
  }
  @PostMapping("/signin")
  public String signin(javax.servlet.http.HttpServletRequest request) {
    request.changeSessionId();
    request.getSession().setAttribute("user", request.getParameter("u"));
    return "";
  }
}

// Depth: Servlet API (an HttpServlet mapped by @WebServlet).
@WebServlet("/login")
class LoginServlet extends HttpServlet {
  @Override // expect-finding: java.session-fixation  covers: Servlet API
  protected void doPost(HttpServletRequest request, HttpServletResponse response) {
    HttpSession session = request.getSession();
    session.setAttribute("user", request.getParameter("u"));
  }
}
@WebServlet(name = "signin", urlPatterns = {"/signin"})
class SigninServlet extends HttpServlet {
  @Override
  protected void doPost(HttpServletRequest request, HttpServletResponse response) {
    request.getSession().invalidate();
    request.getSession(true).setAttribute("user", request.getParameter("u"));
  }
}
// Not a login route: a preferences servlet, and a non-servlet class with a doPost helper.
@WebServlet("/prefs")
class PrefsServlet extends HttpServlet {
  protected void doPost(HttpServletRequest request, HttpServletResponse response) {
    request.getSession().setAttribute("theme", request.getParameter("t"));
  }
}
class LoginHelper {
  void doPost(HttpServletRequest request) {
    request.getSession().setAttribute("user", request.getParameter("u"));
  }
}
