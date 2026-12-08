class Redos {
    val email = Regex("^([a-zA-Z0-9]+)*@example\\.com$") // expect-finding: kt.redos covers: kotlin.text.Regex

    // Hardened.
    val safe = Regex("^[a-zA-Z0-9]+@example\\.com$")

    // Depth: java.util.regex.
    val javaEmail = Pattern.compile("^([a-zA-Z0-9]+)*@example\\.com$") // expect-finding: kt.redos covers: java.util.regex.Pattern
    val javaSafe = Pattern.compile("^[a-zA-Z0-9]+@example\\.com$")
}
