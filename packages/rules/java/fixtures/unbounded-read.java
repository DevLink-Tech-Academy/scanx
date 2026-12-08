import javax.servlet.http.HttpServletRequest;
import org.apache.commons.io.IOUtils;
import org.apache.commons.io.input.BoundedInputStream;

class UnboundedRead {
  byte[] body(HttpServletRequest request) throws Exception {
    return request.getInputStream().readAllBytes(); // expect-finding: java.unbounded-read  covers: Servlet API
  }
  byte[] bodyIo(HttpServletRequest request) throws Exception {
    return IOUtils.toByteArray(request.getInputStream()); // expect-finding: java.unbounded-read  covers: Apache Commons IO
  }
  // Not the request: a bundled classpath resource (WebGoat ImageServlet, Plan 14 live delta).
  byte[] logo() throws Exception {
    return new ClassPathResource("images/logo.png").getInputStream().readAllBytes();
  }
  // Hardened: the declared length is checked first (Plan 14 review minor).
  byte[] bodyChecked(HttpServletRequest request) throws Exception {
    if (request.getContentLength() > 1 << 20) throw new IllegalArgumentException();
    return request.getInputStream().readAllBytes();
  }
  // Hardened: bounded.
  byte[] bodySafe(HttpServletRequest request) throws Exception {
    return new BoundedInputStream(request.getInputStream(), 1 << 20).readAllBytes();
  }
  // Depth: Spring StreamUtils.
  byte[] bodySpring(HttpServletRequest request) throws Exception {
    return StreamUtils.copyToByteArray(request.getInputStream()); // expect-finding: java.unbounded-read  covers: Spring StreamUtils
  }
  // Depth: Guava ByteStreams.
  byte[] bodyGuava(HttpServletRequest request) throws Exception {
    return ByteStreams.toByteArray(request.getInputStream()); // expect-finding: java.unbounded-read  covers: Guava ByteStreams
  }
  // Hardened: Guava's own bound on the request stream.
  byte[] bodyGuavaSafe(HttpServletRequest request) throws Exception {
    return ByteStreams.toByteArray(ByteStreams.limit(request.getInputStream(), 1 << 20));
  }
  // Not the request: a file stream.
  byte[] fileGuava(java.io.InputStream in) throws Exception {
    return ByteStreams.toByteArray(new java.io.FileInputStream("data.bin"));
  }
}
