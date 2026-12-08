import android.content.Intent
import android.webkit.WebView

class WebViewCodeLoading {
    // Vulnerable: an Intent extra becomes the URL a WebView loads.
    fun vulnerable(intent: Intent, webView: WebView) {
        val url = intent.getStringExtra("url")
        webView.loadUrl(url) // expect-finding: kt.webview-code-loading covers: Android WebView
    }

    // Vulnerable: the deep-link Uri itself (a bare property access, no call)
    // is the source.
    fun vulnerableFromIntentData(intent: Intent, webView: WebView) {
        val url = intent.data.toString()
        webView.loadUrl(url) // expect-finding: kt.webview-code-loading covers: Android WebView
    }

    // Vulnerable: user-controlled script text is evaluated inside the WebView.
    fun vulnerableEvaluate(intent: Intent, webView: WebView) {
        val script = intent.getStringExtra("script")
        webView.evaluateJavascript(script, null) // expect-finding: kt.webview-code-loading covers: Android WebView
    }

    // Vulnerable: the deep-link Uri's STRING form, `intent.dataString` — a
    // different property than the bare `intent.data` Uri above (Task 7;
    // pinned InsecureShop FN, WebView2Activity.kt:36).
    fun vulnerableFromDataString(intent: Intent, webView: WebView) {
        webView.loadUrl(intent.dataString) // expect-finding: kt.webview-code-loading covers: Android WebView
    }

    // Vulnerable: an Intent extras Bundle's getString, reached through a
    // safe-call chain off `intent.extras` (Task 7; pinned InsecureShop FN,
    // WebView2Activity.kt:40).
    fun vulnerableFromExtras(intent: Intent, webView: WebView) {
        webView.loadUrl(intent.extras?.getString("url")) // expect-finding: kt.webview-code-loading covers: Android WebView
    }

    // Hardened: a fixed, in-app https URL.
    fun hardened(webView: WebView) {
        webView.loadUrl("https://example.com/help")
    }

    // Hardened: a DIFFERENT Intent property (`intent.action`) — structurally
    // the same shape (navigation_expression off `intent`) as
    // `intent.dataString`, but a different leaf, so the new source clause
    // must not over-match it.
    fun hardenedIntentAction(intent: Intent, webView: WebView) {
        webView.loadUrl(intent.action)
    }

    // Hardened: a DIFFERENT extras accessor (`getInt`, not `getString`) — the
    // new `intent.extras?.getString($X)` source clause must not over-match
    // this sibling method.
    fun hardenedExtrasGetInt(intent: Intent, webView: WebView) {
        webView.loadUrl((intent.extras?.getInt("count") ?: 0).toString())
    }
}
