// scanx-fixture-ignore: kt.path-traversal (Paths.get(...) is also a path sink; adjudicates only the write)
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import javax.servlet.http.HttpServletRequest

// Depth: java.nio.file writes with a request-chosen path.
class FileWriteNio {
    fun bytes(request: HttpServletRequest, data: ByteArray) {
        val out = request.getParameter("out")
        Files.write(Paths.get("/srv/files/" + out), data) // expect-finding: kt.file-write covers: java.nio.file
    }

    fun text(request: HttpServletRequest, data: String) {
        val out = request.getParameter("out")
        Files.writeString(Paths.get("/srv/files/" + out), data) // expect-finding: kt.file-write covers: java.nio.file
    }

    fun stream(request: HttpServletRequest) {
        val out = request.getParameter("out")
        Files.newOutputStream(Paths.get("/srv/files/" + out)) // expect-finding: kt.file-write covers: java.nio.file
    }

    // Hardened: fixed path; request data is only the content.
    fun fixed(request: HttpServletRequest) {
        Files.write(Paths.get("/srv/files/report.txt"), request.getParameter("body").toByteArray())
        Files.writeString(Paths.get("/srv/files/report.txt"), request.getParameter("body"))
        Files.newOutputStream(Paths.get("/srv/files/report.txt"))
    }

    // Hardened: only the name component.
    fun basename(request: HttpServletRequest, data: ByteArray) {
        val out = File(request.getParameter("out")).name
        Files.write(Paths.get("/srv/files/" + out), data)
    }

    // Ordinary receiver of the same method name.
    fun buffer(request: HttpServletRequest) {
        val buf = ByteArrayOutputStream()
        buf.write(request.getParameter("out").toByteArray())
    }
}
