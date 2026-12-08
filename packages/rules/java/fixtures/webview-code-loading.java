import android.app.Activity;
import android.webkit.WebView;

class WebViewLoading extends Activity {
  void open(WebView wv) {
    String url = getIntent().getStringExtra("url");
    wv.loadUrl(url); // expect-finding: java.webview-code-loading  covers: Android WebView
  }
  // Hardened: fixed URL.
  void openSafe(WebView wv) {
    wv.loadUrl("https://example.com/help");
  }
}
