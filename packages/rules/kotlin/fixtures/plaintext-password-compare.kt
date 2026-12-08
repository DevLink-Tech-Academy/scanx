class PlaintextPasswordCompare {
    fun login(u: User, input: String): Boolean {
        return u.password == input // expect-finding: kt.plaintext-password-compare covers: String equality
    }

    // Hardened.
    fun loginSafe(u: User, input: String, enc: Encoder): Boolean = enc.matches(input, u.passwordHash)
}

class User(val password: String, val passwordHash: String)
interface Encoder { fun matches(a: String, b: String): Boolean }

class Guard {
    fun changed(u: User, pw: String): Boolean = u.password != pw
}
