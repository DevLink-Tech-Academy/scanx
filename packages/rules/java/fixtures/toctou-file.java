import java.io.File;
import java.io.FileWriter;

class Toctou {
  void save(File f, String data) throws Exception {
    if (!f.exists()) {
      new FileWriter(f).write(data); // expect-finding: java.toctou-file  covers: java.io.File
    }
  }
  // Hardened: atomic create.
  void saveSafe(java.nio.file.Path p, byte[] data) throws Exception {
    java.nio.file.Files.write(p, data, java.nio.file.StandardOpenOption.CREATE_NEW);
  }
  // Depth (phase 3): java.nio.file check-then-use on the same Path.
  void nioSave(java.nio.file.Path p, byte[] data) throws Exception {
    if (!java.nio.file.Files.exists(p)) {
      java.nio.file.Files.write(p, data); // expect-finding: java.toctou-file  covers: java.nio.file
    }
  }
  void nioDelete(java.nio.file.Path p) throws Exception {
    if (Files.isRegularFile(p)) {
      Files.delete(p); // expect-finding: java.toctou-file
    }
  }
  void nioStream(java.nio.file.Path p) throws Exception {
    if (Files.notExists(p)) {
      Files.newOutputStream(p).close(); // expect-finding: java.toctou-file
    }
  }
  // Hardened: the checked path is not the one written.
  void nioOtherPath(java.nio.file.Path dir, java.nio.file.Path out, byte[] data) throws Exception {
    if (Files.exists(dir)) {
      Files.write(out, data);
    }
  }
}
