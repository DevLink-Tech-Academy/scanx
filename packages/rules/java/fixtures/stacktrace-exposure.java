class StacktraceExposure {
  void handle(Exception e, javax.servlet.http.HttpServletResponse response) throws Exception {
    response.getWriter().write(ExceptionUtils.getStackTrace(e)); // expect-finding: java.stacktrace-exposure  covers: Servlet API
  }
  // Hardened: generic message.
  void handleSafe(Exception e, javax.servlet.http.HttpServletResponse response) throws Exception {
    response.getWriter().write("Internal error");
  }
  // Depth: Throwable.printStackTrace into the response writer.
  void printed(Exception e, javax.servlet.http.HttpServletResponse response) throws Exception {
    e.printStackTrace(response.getWriter()); // expect-finding: java.stacktrace-exposure  covers: Throwable.printStackTrace
  }
  void printedLocal(Exception e, javax.servlet.http.HttpServletResponse response) throws Exception {
    java.io.PrintWriter out = response.getWriter();
    e.printStackTrace(out); // expect-finding: java.stacktrace-exposure
  }
  // Hardened: to the server log / a string buffer, not the response.
  void printedLog(Exception e) {
    java.io.StringWriter sw = new java.io.StringWriter();
    e.printStackTrace(new java.io.PrintWriter(sw));
    e.printStackTrace(System.err);
    e.printStackTrace();
  }
  // Hardened: the writer of a log file / report, not of the HTTP response.
  void printedLogFile(Exception e, LogFile logFile, Report report) {
    e.printStackTrace(logFile.getWriter());
    java.io.PrintWriter out = report.getWriter();
    e.printStackTrace(out);
  }
  // Depth: Spring MVC error bodies.
  @ExceptionHandler(Exception.class) public String onError(Exception ex) { // expect-finding: java.stacktrace-exposure  covers: Spring MVC
    return "Error: " + ex.getMessage();
  }
  ResponseEntity<String> failing(Exception e) {
    return ResponseEntity.status(500).body(ExceptionUtils.getStackTrace(e)); // expect-finding: java.stacktrace-exposure
  }
  ResponseEntity<String> failingMessage(Exception e) {
    return ResponseEntity.badRequest().body(e.getMessage()); // expect-finding: java.stacktrace-exposure
  }
  // Hardened: generic bodies; and an ordinary message object's getMessage() is not an error detail.
  @ExceptionHandler(Exception.class) public String onErrorSafe(Exception ex) {
    return "Internal error";
  }
  ResponseEntity<String> failingSafe(Exception e) {
    return ResponseEntity.status(500).body("Internal error");
  }
  ResponseEntity<String> chat(ChatMessage message) {
    return ResponseEntity.ok(message.getMessage());
  }
}
