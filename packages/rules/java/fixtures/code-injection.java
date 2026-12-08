class CodeInjection {
  void script(@RequestParam("e") String expr, javax.script.ScriptEngine engine) throws Exception {
    engine.eval(expr); // expect-finding: java.code-injection  covers: javax.script ScriptEngine
  }
  void groovy(@RequestParam("s") String src) {
    new GroovyShell().evaluate(src); // expect-finding: java.code-injection  covers: Groovy
  }
  // Hardened: constant script.
  void fixed(javax.script.ScriptEngine engine) throws Exception {
    engine.eval("1 + 1");
  }
  // Depth: JShell evaluating request data as Java source.
  void jshell(@RequestParam("src") String src) {
    JShell.create().eval(src); // expect-finding: java.code-injection  covers: JShell
  }
  void jshellVar(@RequestParam("src") String src, jdk.jshell.JShell jshell) {
    jshell.eval("int x = " + src + ";"); // expect-finding: java.code-injection
  }
  // Hardened: a constant snippet.
  void jshellSafe(jdk.jshell.JShell jshell) {
    jshell.eval("int x = 1;");
  }
  // Depth: BeanShell interpreting request data.
  void beanshell(@RequestParam("src") String src) throws Exception {
    new bsh.Interpreter().eval(src); // expect-finding: java.code-injection  covers: BeanShell
  }
  void beanshellVar(@RequestParam("src") String src, bsh.Interpreter interpreter) throws Exception {
    interpreter.eval("result = " + src); // expect-finding: java.code-injection
  }
  // Hardened: constant script; the request value is only bound as a variable.
  void beanshellSafe(@RequestParam("src") String src, bsh.Interpreter interpreter) throws Exception {
    interpreter.set("input", src);
    interpreter.eval("result = input.length()");
  }
}
