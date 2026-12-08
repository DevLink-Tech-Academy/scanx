import java.io.*;
import java.nio.file.*;

class PathTraversal {
  void readFile(javax.servlet.http.HttpServletRequest request) throws Exception {
    new FileInputStream("/srv/data/" + request.getParameter("f")); // expect-finding: java.path-traversal  covers: java.io
  }
  void fileObject(@RequestParam("name") String name) {
    new File("/srv/uploads", name); // expect-finding: java.path-traversal
  }
  void nioRead(@RequestParam("p") String p) throws Exception {
    Files.readAllBytes(Paths.get("/srv/data", p)); // expect-finding: java.path-traversal  covers: java.nio.file
  }
  void nioDelete(@RequestParam("p") String p) throws Exception {
    Files.delete(Path.of(p)); // expect-finding: java.path-traversal
  }
  void resource(@RequestParam("p") String p) {
    new FileSystemResource(p); // expect-finding: java.path-traversal  covers: Spring Resource
  }
  // Hardened: only the file-name component survives.
  void safe(@RequestParam("name") String name) {
    new File("/srv/uploads", FilenameUtils.getName(name));
  }
  // Plan 7 Task 9: fully-qualified constructor forms (OWASP Benchmark style).
  void qualified(@RequestParam("p") String p) throws Exception {
    new java.io.File(p); // expect-finding: java.path-traversal
    new java.io.FileInputStream("/srv/" + p); // expect-finding: java.path-traversal
  }
  // Depth (phase 3): servlet-context resources named by the request.
  Object servletResource(javax.servlet.http.HttpServletRequest request) throws Exception {
    return request.getServletContext().getResourceAsStream("/WEB-INF/" + request.getParameter("doc")); // expect-finding: java.path-traversal  covers: ServletContext resources
  }
  Object servletRealPath(@RequestParam("p") String p) {
    return getServletContext().getRealPath(p); // expect-finding: java.path-traversal
  }
  Object servletResourceUrl(@RequestParam("p") String p, javax.servlet.ServletContext servletContext) throws Exception {
    return servletContext.getResource(p); // expect-finding: java.path-traversal
  }
  // Hardened: fixed resource; a class-path lookup on an ordinary receiver.
  Object servletResourceSafe(@RequestParam("p") String p, javax.servlet.ServletContext servletContext, ResourceBundleIndex bundles) {
    servletContext.getResourceAsStream("/WEB-INF/config.xml");
    return bundles.getResource(p);
  }
}
