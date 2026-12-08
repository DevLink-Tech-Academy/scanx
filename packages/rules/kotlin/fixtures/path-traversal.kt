import android.content.Intent
import java.io.File
import java.io.FileInputStream

class PathTraversal {
    fun read(intent: Intent): String {
        val name = intent.getStringExtra("file")
        return File("/data/app/files", name).readText() // expect-finding: kt.path-traversal covers: java.io.File
    }

    fun stream(intent: Intent) {
        val p = intent.getStringExtra("p")
        FileInputStream(p) // expect-finding: kt.path-traversal covers: java.io streams
    }

    // Hardened: only the name component.
    fun safe(intent: Intent): String {
        val name = File(intent.getStringExtra("file")).name
        return File("/data/app/files", name).readText()
    }

    // Depth: java.nio.file.
    fun nio(intent: Intent): ByteArray {
        val name = intent.getStringExtra("file")
        return java.nio.file.Files.readAllBytes(Paths.get("/data/app/files/" + name)) // expect-finding: kt.path-traversal covers: java.nio.file
    }

    // Hardened: only the name component.
    fun nioSafe(intent: Intent): ByteArray {
        val name = File(intent.getStringExtra("file")).name
        return java.nio.file.Files.readAllBytes(Paths.get("/data/app/files/" + name))
    }
}
