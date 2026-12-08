package app

import android.content.Intent
import android.webkit.WebView

class WebViewActivity {
    fun onCreate(intent: Intent, webView: WebView) {
        val url = intent.getStringExtra("url")
        webView.loadUrl(url) // seeded: kt.webview-code-loading
    }
}
