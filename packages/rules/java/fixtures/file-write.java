import java.io.*;
import java.nio.file.*;

class FileWrite {
  void stream(@RequestParam("out") String out) throws Exception {
    new FileOutputStream("/srv/out/" + out); // expect-finding: java.file-write  covers: java.io
  }
  void writer(javax.servlet.http.HttpServletRequest request) throws Exception {
    new FileWriter(request.getParameter("log")); // expect-finding: java.file-write
  }
  void nioWrite(@RequestParam("p") String p, byte[] data) throws Exception {
    Files.write(Paths.get("/srv/out"), data);
    Files.writeString(Path.of("/srv/out/" + p), "x"); // expect-finding: java.file-write expect-finding: java.path-traversal  covers: java.nio.file
  }
  // Hardened: tainted content, fixed path.
  void contentOnly(@RequestParam("body") String body) throws Exception {
    Files.writeString(Path.of("/srv/out/report.txt"), body);
  }
  // Plan 7 Task 9: fully-qualified constructor form.
  void qualified(@RequestParam("p") String p) throws Exception {
    new java.io.FileOutputStream(p); // expect-finding: java.file-write
  }
  // Depth: Spring MultipartFile.transferTo to a request-bound destination.
  void transfer(@RequestParam("dest") java.nio.file.Path dest, org.springframework.web.multipart.MultipartFile file) throws Exception {
    file.transferTo(dest); // expect-finding: java.file-write  covers: Spring MultipartFile
  }
  void transferSafe(org.springframework.web.multipart.MultipartFile file) throws Exception {
    file.transferTo(java.nio.file.Path.of("/srv/out/upload.bin"));
  }
  // Depth (phase 3): Apache Commons IO writers with a request-chosen File.
  void commonsIo(@RequestParam("p") String p, @RequestParam("body") String body, javax.servlet.http.HttpServletRequest request) throws Exception {
    java.io.File target = new java.io.File("/srv/out", p); // expect-finding: java.path-traversal
    FileUtils.writeStringToFile(target, body, "UTF-8"); // expect-finding: java.file-write  covers: Apache Commons IO
    FileUtils.writeByteArrayToFile(target, body.getBytes()); // expect-finding: java.file-write
    FileUtils.copyInputStreamToFile(request.getInputStream(), target); // expect-finding: java.file-write
  }
  // Hardened: fixed File, tainted content only.
  void commonsIoSafe(@RequestParam("body") String body, javax.servlet.http.HttpServletRequest request) throws Exception {
    java.io.File report = new java.io.File("/srv/out/report.txt");
    FileUtils.writeStringToFile(report, body, "UTF-8");
    FileUtils.copyInputStreamToFile(request.getInputStream(), report);
  }
}
