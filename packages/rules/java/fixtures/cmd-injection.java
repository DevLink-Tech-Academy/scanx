// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (route rules see its controllers too; not adjudicated here)
class CmdInjection {
  void vulnerable(javax.servlet.http.HttpServletRequest request) throws Exception {
    String cmd = request.getParameter("cmd");
    Runtime.getRuntime().exec(cmd); // expect-finding: java.cmd-injection  covers: Runtime.exec
  }
  void safe() throws Exception {
    new ProcessBuilder("ls", "-l").start();
  }

  // --- Spring-annotated controller parameters (W3a) -------------------------
  @RequestMapping("/run")
  String annotatedVulnerable(@RequestHeader("X-Cmd") String cmd, String unbound) throws Exception {
    Runtime.getRuntime().exec(cmd); // expect-finding: java.cmd-injection
    // Unannotated sibling parameter: Spring binds it from the request as well
    // (implicit @RequestParam), so it is a source too (Plan 12 route params).
    Runtime.getRuntime().exec(unbound); // expect-finding: java.cmd-injection
    return "ok";
  }

  // Hardened counterpart: the annotated value is validated against a fixed
  // allowlist and never reaches the sink — the executed command is a constant.
  String annotatedHardened(@RequestParam("cmd") String cmd) throws Exception {
    if (!"ls".equals(cmd)) throw new IllegalArgumentException("unsupported command");
    new ProcessBuilder("ls", "-l").start();
    return "ok";
  }

  // Depth: ProcessBuilder with a request-controlled command.
  void builder(javax.servlet.http.HttpServletRequest request) throws Exception {
    new ProcessBuilder(request.getParameter("cmd")).start(); // expect-finding: java.cmd-injection  covers: ProcessBuilder
  }

  // Depth: Apache Commons Exec — a request-built command line handed to DefaultExecutor.
  void commonsExec(javax.servlet.http.HttpServletRequest request, DefaultExecutor executor) throws Exception {
    executor.execute(CommandLine.parse("convert " + request.getParameter("file"))); // expect-finding: java.cmd-injection  covers: Apache Commons Exec
  }
  void commonsExecCtor(@RequestParam("cmd") String cmd, DefaultExecutor executor) throws Exception {
    executor.execute(new CommandLine(cmd)); // expect-finding: java.cmd-injection
  }
  // Hardened: a fixed program; the request value is a single argument (no command-line parsing).
  void commonsExecSafe(@RequestParam("file") String file, DefaultExecutor executor) throws Exception {
    CommandLine line = new CommandLine("convert");
    line.addArgument(file);
    executor.execute(line);
    executor.execute(CommandLine.parse("convert in.png out.jpg"));
  }
}
