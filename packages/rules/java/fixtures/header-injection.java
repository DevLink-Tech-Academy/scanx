// scanx-fixture-ignore: *.insecure-cookie (cookies here only carry header-injection data)
import javax.servlet.http.*;

class HeaderInjection {
  void setIt(@RequestParam("t") String trace, HttpServletResponse response) {
    response.setHeader("X-Trace", trace); // expect-finding: java.header-injection  covers: Servlet API
  }
  void addIt(HttpServletRequest request, HttpServletResponse response) {
    response.addHeader("X-Name", request.getParameter("name")); // expect-finding: java.header-injection
  }
  // Hardened: servlet containers reject CRLF in cookie values; constant header.
  void cookie(@RequestParam("lang") String lang, HttpServletResponse response) {
    response.addCookie(new Cookie("lang", lang));
  }
  // Depth: Spring MVC ResponseEntity builder header.
  ResponseEntity<String> spring(@RequestParam("t") String trace) {
    return ResponseEntity.ok().header("X-Trace", trace).body("ok"); // expect-finding: java.header-injection  covers: Spring MVC
  }
  ResponseEntity<Void> springStatus(@RequestParam("t") String trace) {
    return ResponseEntity.status(201).header("X-Trace", trace).build(); // expect-finding: java.header-injection
  }
  // Hardened: constant header values.
  ResponseEntity<String> springSafe(@RequestParam("t") String trace) {
    return ResponseEntity.ok().header("X-Trace", "fixed").body(trace);
  }
  // Depth: JAX-RS Response builder header.
  javax.ws.rs.core.Response jaxrs(HttpServletRequest request) {
    return javax.ws.rs.core.Response.ok().header("X-Trace", request.getParameter("t")).build(); // expect-finding: java.header-injection  covers: JAX-RS
  }
  Response jaxrsStatus(@RequestParam("t") String trace) {
    return Response.status(302).header("X-Trace", trace).build(); // expect-finding: java.header-injection
  }
  // Hardened: constant header value.
  Response jaxrsSafe(@RequestParam("t") String trace) {
    return Response.ok(trace).header("X-Trace", "fixed").build();
  }
}
