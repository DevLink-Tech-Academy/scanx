import android.content.Intent
import android.util.Log

class SensitiveLog {
    fun onLogin(intent: Intent) {
        val pwd = intent.getStringExtra("password")
        Log.d("Auth", "password=" + pwd) // expect-finding: kt.sensitive-log covers: android.util.Log
    }

    // Hardened: non-sensitive extra.
    fun onOpen(intent: Intent) {
        Log.d("Nav", "screen=" + intent.getStringExtra("screen"))
    }

    // Plan 12 Task 12: a property named like a secret reaches a log; masked is fine.
    fun audit(user: User, logger: org.slf4j.Logger) {
        logger.info("user " + user.email + " token " + user.token) // expect-finding: kt.sensitive-log covers: SLF4J
        logger.info("card " + mask(user.cardNumber))
    }
}
