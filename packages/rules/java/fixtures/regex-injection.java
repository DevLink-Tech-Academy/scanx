class RegexInjection {
  void compile(@RequestParam("p") String p) {
    java.util.regex.Pattern.compile(p); // expect-finding: java.regex-injection  covers: java.util.regex.Pattern
  }
  void split(@RequestParam("p") String p, String input) {
    input.split(p); // expect-finding: java.regex-injection  covers: String regex methods
  }
  // Hardened (and a known gap): .matches(x) is type-blind — String.matches(regex) vs a
  // matcher object's matches(input) (WebGoat WebWolfTraceRepository) — so it is not a sink.
  void matcherObject(@RequestParam("p") String p, java.util.function.Predicate<String> e) {
    e.test(p);
  }
  // Hardened: quoted.
  void quoted(@RequestParam("p") String p) {
    java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(p));
  }
}
