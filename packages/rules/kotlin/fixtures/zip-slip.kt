import java.io.File
import java.util.zip.ZipInputStream

class ZipSlip {
    fun unzip(zis: ZipInputStream, dest: File) {
        val entry = zis.nextEntry
        val out = File(dest, entry.name) // expect-finding: kt.zip-slip covers: java.util.zip
    }

    // Hardened: canonical containment check.
    fun unzipSafe(zis: ZipInputStream, dest: File) {
        val entry = zis.nextEntry
        val out = File(dest, entry.name)
        require(out.canonicalPath.startsWith(dest.canonicalPath + File.separator))
    }

    // Depth: Apache Commons Compress.
    fun untar(tar: TarArchiveInputStream, dest: File) {
        val entry = tar.nextTarEntry
        val out = File(dest, entry.name) // expect-finding: kt.zip-slip covers: Apache Commons Compress
    }

    // Hardened: canonical containment check.
    fun untarSafe(tar: TarArchiveInputStream, dest: File) {
        val entry = tar.nextTarEntry
        val out = File(dest, entry.name)
        require(out.canonicalPath.startsWith(dest.canonicalPath + File.separator))
    }
}
