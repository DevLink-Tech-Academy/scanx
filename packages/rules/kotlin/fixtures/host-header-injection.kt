import javax.mail.internet.MimeMessage
import javax.servlet.http.HttpServletRequest

class HostHeader {
    fun reset(request: HttpServletRequest, msg: MimeMessage) {
        val host = request.getHeader("Host")
        msg.setText("Reset: https://" + host + "/reset?t=1") // expect-finding: kt.host-header-injection covers: JavaMail
    }

    fun resetServerName(request: HttpServletRequest, msg: MimeMessage) {
        val host = request.serverName
        msg.setText("Reset: https://$host/reset") // expect-finding: kt.host-header-injection covers: JavaMail
    }

    // Hardened: configured base URL.
    fun resetSafe(msg: MimeMessage, baseUrl: String) {
        msg.setText("Reset: $baseUrl/reset?t=1")
    }
}
