const val API_KEY = "ak_live_12345678" // expect-finding: kt.hardcoded-credential covers: Kotlin val / const val

class HardcodedCredential {
    private val dbPassword = "hunter2hunter2" // expect-finding: kt.hardcoded-credential covers: Kotlin val / const val

    fun connect(s: Settings) {
        val password = "Sup3rS3cret!" // expect-finding: kt.hardcoded-credential covers: Kotlin val / const val
        s.authToken = "tok_abcdefgh" // expect-finding: kt.hardcoded-credential covers: property assignment
    }

    // Hardened.
    private val secret = System.getenv("APP_SECRET")

    // Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
    // placeholder shape, plus "not supplied / provided / set") are not credentials.
    private val defaultApiKey = "notsupplied"
    private val smtpPassword = "not_provided"
    private val apiToken = "NOT_SET"
    private val adminPassword = "changeme"
    private val stripeApiKey = "your_api_key"
    private val appSecret = "<secret>"
    private val vaultToken = "${TOKEN}"
    private val jwtSecret = "xxxxxxxx"
    private val sessionSecret = "example-session-secret"
    private val ldapPassword = "%LDAP_PASSWORD%"
    // A real value that merely starts with a placeholder word still counts.
    private val backupPassword = "notsupplied42!" // expect-finding: kt.hardcoded-credential
}

class Settings { var authToken: String = "" }
