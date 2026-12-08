import android.content.Intent

class CmdInjection {
    // Vulnerable: an Intent extra is carried by a local `val` (a
    // property_declaration hop) straight into Runtime.exec.
    fun vulnerable(intent: Intent) {
        val cmd = intent.getStringExtra("cmd")
        Runtime.getRuntime().exec(cmd) // expect-finding: kt.cmd-injection covers: Runtime.exec
    }

    // Vulnerable: the same extra reaches exec through a string template
    // ("... $cmd"), the kotlin form of C#'s interpolated-string flow.
    fun vulnerableTemplate(intent: Intent) {
        val cmd = intent.getStringExtra("cmd")
        val line = "sh -c $cmd"
        Runtime.getRuntime().exec(line) // expect-finding: kt.cmd-injection covers: Runtime.exec
    }

    // Hardened: the command line is a fixed literal, so nothing user-derived
    // reaches exec.
    fun hardened() {
        Runtime.getRuntime().exec("ls -l")
    }
}

// Depth phase 1: ProcessBuilder built from request data.
class KtProcessBuilder {
    // Vulnerable: the request value is one argument of a `sh -c` command line.
    fun vulnerable(request: javax.servlet.http.HttpServletRequest) {
        val cmd = request.getParameter("cmd")
        ProcessBuilder("sh", "-c", cmd).start() // expect-finding: kt.cmd-injection covers: ProcessBuilder
    }

    // Vulnerable: the command list is set through .command(listOf(...)).
    fun vulnerableCommand(request: javax.servlet.http.HttpServletRequest) {
        val cmd = request.getParameter("cmd")
        ProcessBuilder().command(listOf("sh", "-c", cmd)).start() // expect-finding: kt.cmd-injection covers: ProcessBuilder
    }

    // Vulnerable: a ProcessBuilder held in a local, then .command(...).
    fun vulnerableLocal(request: javax.servlet.http.HttpServletRequest) {
        val cmd = request.getParameter("cmd")
        val pb = ProcessBuilder()
        pb.command("sh", "-c", cmd) // expect-finding: kt.cmd-injection covers: ProcessBuilder
        pb.start()
    }

    // Hardened: a fixed argument list; nothing user-derived is executed.
    fun hardened() {
        ProcessBuilder("ls", "-l").start()
        ProcessBuilder().command(listOf("ls", "-l")).start()
        val pb = ProcessBuilder()
        pb.command("ls", "-l")
    }
}
