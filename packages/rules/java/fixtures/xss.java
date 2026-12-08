import javax.servlet.http.*;

class Xss {
  void write(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.getWriter().write("<h1>" + request.getParameter("name") + "</h1>"); // expect-finding: java.xss  covers: Servlet API
  }
  void println(@RequestParam("q") String q, HttpServletResponse resp) throws Exception {
    resp.getWriter().println(q); // expect-finding: java.xss
  }
  void jspOut(@RequestParam("q") String q, JspWriter out) throws Exception {
    out.print(q); // expect-finding: java.xss  covers: JspWriter (tag handlers)
  }
  // Hardened: encoded; and a log print is not a response.
  void encoded(@RequestParam("q") String q, HttpServletResponse resp) throws Exception {
    resp.getWriter().write(StringEscapeUtils.escapeHtml4(q));
  }
  void logged(@RequestParam("q") String q) {
    System.out.print(q);
  }
  // FP tuning X1: a response declared JSON is not rendered as HTML.
  void json(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.setContentType("application/json");
    response.getWriter().write(request.getParameter("body"));
  }
  void jsonSpring(@RequestParam("q") String q, HttpServletResponse resp) throws Exception {
    resp.setContentType(MediaType.APPLICATION_JSON_VALUE);
    resp.getWriter().print(q);
  }
  void problemJson(@RequestParam("q") String q, HttpServletResponse resp) throws Exception {
    resp.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
    resp.getWriter().println(q);
  }
  // Review M4: a function that also declares an HTML / text response is not JSON-only.
  void jsonOrHtml(@RequestParam("q") String q, @RequestParam("fmt") String fmt, HttpServletResponse resp) throws Exception {
    if ("json".equals(fmt)) resp.setContentType("application/json");
    else resp.setContentType("text/html;charset=UTF-8");
    resp.getWriter().write(q); // expect-finding: java.xss
  }
  // ...while an HTML (or undeclared) content type still reports.
  void html(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.setContentType("text/html");
    response.getWriter().write(request.getParameter("body")); // expect-finding: java.xss
  }
  // Hardened: a PrintWriter over a LOG FILE is not a response (WebGoat Ping.java).
  void fileLog(@RequestParam("q") String q, java.io.File f) throws Exception {
    try (java.io.PrintWriter pw = new java.io.PrintWriter(f)) {
      pw.println(q);
    }
  }
  // Depth: Spring MVC handler bodies. A @ResponseBody String is written by the
  // String converter, negotiated to text/html for a browser; the finding is
  // reported at the handler (its first annotation).
  @GetMapping("/hello") @ResponseBody public String hello(@RequestParam("name") String name) { // expect-finding: java.xss  covers: Spring MVC
    return "<h1>Hello " + name + "</h1>";
  }
  @GetMapping(value = "/page", produces = MediaType.TEXT_HTML_VALUE) public String page(@RequestParam("q") String q) { // expect-finding: java.xss
    return "<p>" + q + "</p>";
  }
  @GetMapping("/entity") public ResponseEntity<String> entity(@RequestParam("q") String q) { // expect-finding: java.xss
    return ResponseEntity.ok("<p>" + q + "</p>");
  }
  ResponseEntity<String> htmlEntity(HttpServletRequest request) {
    String q = request.getParameter("q");
    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<p>" + q + "</p>"); // expect-finding: java.xss
  }
  // Hardened: encoded body, a JSON-typed handler, a constant, and a non-String entity (JSON).
  @GetMapping("/helloSafe") @ResponseBody public String helloSafe(@RequestParam("name") String name) {
    return "<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>";
  }
  @GetMapping(value = "/json", produces = MediaType.APPLICATION_JSON_VALUE) @ResponseBody public String json(@RequestParam("q") String q) {
    return "{\"q\":\"" + q + "\"}";
  }
  @GetMapping("/fixed") @ResponseBody public String fixed(@RequestParam("q") String q) {
    return "<h1>Hello</h1>";
  }
  public ResponseEntity<UserDto> user(@RequestBody UserDto dto) {
    return ResponseEntity.ok(dto);
  }
  ResponseEntity<String> jsonEntity(HttpServletRequest request) {
    String q = request.getParameter("q");
    return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(q);
  }
  // Depth: JAX-RS resource returning request data as text/html.
  @GET @Produces(MediaType.TEXT_HTML) public String greet(@QueryParam("name") String name) { // expect-finding: java.xss  covers: JAX-RS
    return "<h1>" + name + "</h1>";
  }
  @GET @Produces("text/html") public Response greetResponse(@PathParam("name") String name) { // expect-finding: java.xss
    return Response.ok("<h1>" + name + "</h1>").build();
  }
  Response greetTyped(@QueryParam("name") String name) {
    return Response.ok("<h1>" + name + "</h1>", MediaType.TEXT_HTML).build(); // expect-finding: java.xss
  }
  // Hardened: JAX-RS JSON / encoded / constant.
  @GET @Produces(MediaType.APPLICATION_JSON) public String greetJson(@QueryParam("name") String name) {
    return "{\"name\":\"" + name + "\"}";
  }
  @GET @Produces(MediaType.TEXT_HTML) public String greetEncoded(@QueryParam("name") String name) {
    return "<h1>" + Encode.forHtml(name) + "</h1>";
  }
  Response greetTypedSafe(@QueryParam("name") String name) {
    return Response.ok("<h1>Hello</h1>", MediaType.TEXT_HTML).build();
  }
}
