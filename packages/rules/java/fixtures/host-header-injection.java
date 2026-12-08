import javax.servlet.http.*;

class HostHeaderInjection {
  void resetMail(HttpServletRequest request, javax.mail.internet.MimeMessage msg) throws Exception {
    String link = "https://" + request.getHeader("Host") + "/reset?t=abc";
    msg.setText("Reset: " + link); // expect-finding: java.host-header-injection  covers: JavaMail
  }
  // Hardened: configured base URL.
  void resetMailSafe(javax.mail.internet.MimeMessage msg, String baseUrl) throws Exception {
    msg.setText("Reset: " + baseUrl + "/reset?t=abc");
  }
  // Depth: Spring Mail helper.
  void resetSpring(HttpServletRequest request, org.springframework.mail.javamail.MimeMessageHelper helper) throws Exception {
    helper.setText("Reset: " + request.getRequestURL() + "?t=abc"); // expect-finding: java.host-header-injection  covers: Spring Mail
  }
  void resetSpringSafe(org.springframework.mail.javamail.MimeMessageHelper helper, String baseUrl) throws Exception {
    helper.setText("Reset: " + baseUrl + "/reset?t=abc");
  }
  // Depth: Spring MVC — a bound Host header, or a link built from the current request.
  void resetBound(@RequestHeader("Host") String host, javax.mail.internet.MimeMessage msg) throws Exception {
    msg.setText("Reset: https://" + host + "/reset?t=abc"); // expect-finding: java.host-header-injection  covers: Spring MVC
  }
  void resetBuilder(org.springframework.mail.javamail.MimeMessageHelper helper) throws Exception {
    String link = ServletUriComponentsBuilder.fromCurrentContextPath().path("/reset").queryParam("t", "abc").toUriString();
    helper.setText("Reset: " + link); // expect-finding: java.host-header-injection
  }
  // Hardened: a link from a configured base URL (UriComponentsBuilder over configuration, not the request).
  void resetBuilderSafe(org.springframework.mail.javamail.MimeMessageHelper helper, String baseUrl) throws Exception {
    String link = UriComponentsBuilder.fromHttpUrl(baseUrl).path("/reset").queryParam("t", "abc").toUriString();
    helper.setText("Reset: " + link);
  }
  // Safe: a bound header set on an ordinary (non-mail) receiver's setText / setContent.
  void localeLabel(@RequestHeader("Accept-Language") String lang, javax.swing.JLabel label, Page page) {
    label.setText(lang);
    page.setContent(lang);
  }
}
