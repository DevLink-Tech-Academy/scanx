import java.io.File

class Toctou {
    fun save(f: File, data: String) {
        if (!f.exists()) {
            f.writeText(data) // expect-finding: kt.toctou-file covers: java.io.File
        }
    }

    // Hardened: no separate existence check.
    fun saveSafe(f: File, data: String) {
        f.writeText(data)
    }

    // Depth: java.nio.file check-then-use on the same Path.
    fun nioWrite(p: Path, data: ByteArray) {
        if (!Files.exists(p)) {
            Files.write(p, data) // expect-finding: kt.toctou-file covers: java.nio.file
        }
    }

    fun nioDelete(p: Path) {
        if (Files.exists(p)) {
            Files.delete(p) // expect-finding: kt.toctou-file covers: java.nio.file
        }
    }

    // Hardened: atomic create (CREATE_NEW) with no separate check; a check on a different path.
    fun nioSafe(p: Path, marker: Path, data: ByteArray) {
        Files.write(p, data, StandardOpenOption.CREATE_NEW)
        if (Files.exists(marker)) {
            Files.deleteIfExists(p)
        }
    }
}
