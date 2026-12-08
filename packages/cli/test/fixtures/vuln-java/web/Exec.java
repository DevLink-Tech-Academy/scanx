// web/Exec.java — intra flow
package web;
class Exec {
  void run(javax.servlet.http.HttpServletRequest request) throws Exception {
    String c = request.getParameter("c");
    Runtime.getRuntime().exec(c); // seeded: java.cmd-injection
  }
}
