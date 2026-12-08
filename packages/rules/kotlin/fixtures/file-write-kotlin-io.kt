// scanx-fixture-ignore: kt.path-traversal (the File(...) receiver is also a path sink; adjudicates only the write)
import android.content.Intent
import java.io.File

// Depth: kotlin.io File extension writes.
class FileWriteKotlinIo {
    fun text(intent: Intent, data: String) {
        val out = intent.getStringExtra("out")
        File("/data/app/files/" + out).writeText(data) // expect-finding: kt.file-write covers: kotlin.io File extensions
    }

    fun bytes(intent: Intent, data: ByteArray) {
        val out = intent.getStringExtra("out")
        File("/data/app/files/" + out).writeBytes(data) // expect-finding: kt.file-write covers: kotlin.io File extensions
    }

    // Hardened: fixed path; only the name component.
    fun fixed(data: String) {
        File("/data/app/files/report.txt").writeText(data)
    }

    fun basename(intent: Intent, data: String) {
        val out = File(intent.getStringExtra("out")).name
        File("/data/app/files/" + out).writeText(data)
    }
}
