import java.io.*;
import java.util.zip.*;

class ZipSlip {
  void unzip(InputStream in, File destDir) throws IOException {
    ZipInputStream zis = new ZipInputStream(in);
    ZipEntry entry = zis.getNextEntry();
    while (entry != null) {
      File out = new File(destDir, entry.getName()); // expect-finding: java.zip-slip  covers: java.util.zip
      entry = zis.getNextEntry();
    }
  }
  // Hardened: canonical containment check.
  void unzipSafe(InputStream in, File destDir) throws IOException {
    ZipInputStream zis = new ZipInputStream(in);
    ZipEntry entry = zis.getNextEntry();
    File out = new File(destDir, entry.getName());
    if (!out.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)) {
      throw new IOException("bad entry");
    }
  }
  // Depth: jar and Commons Compress archive streams.
  void unjar(InputStream in, File destDir) throws IOException {
    java.util.jar.JarInputStream jis = new java.util.jar.JarInputStream(in);
    java.util.jar.JarEntry entry = jis.getNextJarEntry();
    File out = new File(destDir, entry.getName()); // expect-finding: java.zip-slip  covers: java.util.jar
  }
  void untar(InputStream in, File destDir) throws IOException {
    TarArchiveInputStream tis = new TarArchiveInputStream(in);
    TarArchiveEntry entry = tis.getNextTarEntry();
    File out = new File(destDir, entry.getName()); // expect-finding: java.zip-slip  covers: Apache Commons Compress
  }
}
