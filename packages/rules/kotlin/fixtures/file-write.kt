import android.content.Intent
import java.io.FileOutputStream
import java.io.FileWriter

class FileWrite {
    fun write(intent: Intent) {
        val out = intent.getStringExtra("out")
        FileOutputStream("/data/app/files/" + out) // expect-finding: kt.file-write covers: java.io streams
    }

    fun log(intent: Intent) {
        FileWriter(intent.getStringExtra("log")) // expect-finding: kt.file-write covers: java.io streams
    }

    // Hardened: fixed path.
    fun fixed() {
        FileOutputStream("/data/app/files/report.txt")
    }
}
