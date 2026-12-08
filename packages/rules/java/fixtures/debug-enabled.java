import android.webkit.WebView;

@EnableWebSecurity(debug = true) // expect-finding: java.debug-enabled
class SecurityConfig {
}

class DebugEnabled {
  void webview() {
    WebView.setWebContentsDebuggingEnabled(true); // expect-finding: java.debug-enabled  covers: Android WebView
  }
  WebSecurityCustomizer customizer() {
    return (web) -> web.debug(true); // expect-finding: java.debug-enabled  covers: Spring Security
  }
  // Hardened.
  void webviewSafe() {
    WebView.setWebContentsDebuggingEnabled(false);
  }
}
