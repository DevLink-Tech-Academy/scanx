package app

import android.database.sqlite.SQLiteDatabase
import android.webkit.WebView

class SafeActivity {
    fun onCreate(db: SQLiteDatabase, webView: WebView, name: String) {
        db.rawQuery("SELECT * FROM users WHERE name = ?", arrayOf(name))
        webView.loadUrl("https://example.com/help")
    }
}
