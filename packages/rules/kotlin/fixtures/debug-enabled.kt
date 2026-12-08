import android.webkit.WebView

class DebugEnabled {
    fun webview() {
        WebView.setWebContentsDebuggingEnabled(true) // expect-finding: kt.debug-enabled covers: Android WebView
    }

    // Hardened: debug builds only.
    fun webviewSafe() {
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
    }

    // Depth: Spring Security debug.
    fun security(): WebSecurityCustomizer = WebSecurityCustomizer { web -> web.debug(true) } // expect-finding: kt.debug-enabled covers: Spring Security
    fun securitySafe(): WebSecurityCustomizer = WebSecurityCustomizer { web -> web.debug(false) }
    // The implicit lambda parameter (Plan 14 review minor).
    fun securityIt(): WebSecurityCustomizer = WebSecurityCustomizer { it.debug(true) } // expect-finding: kt.debug-enabled
    // Not Spring Security: `it` of an unrelated lambda (phase 0 review M6).
    fun other(b: Builder) = b.also { it.debug(true) }
}

// The annotation form Java has (phase 0 review M6).
@EnableWebSecurity(debug = true) // expect-finding: kt.debug-enabled
class SecurityConfig

@EnableWebSecurity
class SecurityConfigSafe
