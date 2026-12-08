import java.io.File;
import java.nio.file.Files;

class InsecureTempfile {
  File make() throws Exception {
    return File.createTempFile("upload", ".tmp"); // expect-finding: java.insecure-tempfile  covers: java.io.File
  }
  // Hardened: NIO with owner-only permissions by default.
  Object safe() throws Exception {
    return Files.createTempFile("upload", ".tmp");
  }
  // Depth (phase 3): Guava's deprecated temp directory (predictable name, default permissions).
  File guavaDir() {
    return com.google.common.io.Files.createTempDir(); // expect-finding: java.insecure-tempfile  covers: Guava Files
  }
  // Hardened: NIO temp directory.
  Object guavaDirSafe() throws Exception {
    return Files.createTempDirectory("upload");
  }
}
