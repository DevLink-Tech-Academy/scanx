class FormatString {
  String fmt(@RequestParam("f") String f) {
    return String.format(f, "x"); // expect-finding: java.format-string  covers: String.format
  }
  // Hardened: constant format.
  String fmtSafe(@RequestParam("f") String f) {
    return String.format("%s", f);
  }
  // Depth: PrintStream.printf.
  void printf(@RequestParam("f") String f) {
    System.out.printf(f); // expect-finding: java.format-string  covers: PrintStream / PrintWriter
  }
  void printfSafe(@RequestParam("f") String f) {
    System.out.printf("%s%n", f);
  }
  // Depth: java.util.Formatter, String.formatted and MessageFormat with a user pattern.
  String formatter(@RequestParam("f") String f) {
    return new java.util.Formatter().format(f, "x").toString(); // expect-finding: java.format-string  covers: java.util.Formatter
  }
  String formatted(@RequestParam("f") String f) {
    return f.formatted("x"); // expect-finding: java.format-string
  }
  String messageFormat(@RequestParam("f") String f) {
    return MessageFormat.format(f, "x"); // expect-finding: java.format-string
  }
  // Hardened: constant patterns; the user value is only an argument.
  String formatterSafe(@RequestParam("f") String f, java.time.format.DateTimeFormatter formatter) {
    String a = new java.util.Formatter().format("%s", f).toString();
    String b = "%s".formatted(f);
    String c = MessageFormat.format("Hello {0}", f);
    return a + b + c + formatter.format(java.time.LocalDate.parse(f));
  }
}
