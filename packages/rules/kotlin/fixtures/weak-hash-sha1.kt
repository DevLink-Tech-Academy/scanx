import java.security.MessageDigest

class WeakHashSha1 {
    // Vulnerable: SHA-1 is cryptographically broken.
    fun digest(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-1") // expect-finding: kt.weak-hash-sha1 covers: java.security.MessageDigest
        return md.digest(data)
    }

    // Hardened: SHA-256 instead.
    fun hardened(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(data)
    }
}

// Depth phase 4: Apache Commons Codec DigestUtils.
class CommonsCodecSha1 {
    fun hex(data: ByteArray): String = DigestUtils.sha1Hex(data) // expect-finding: kt.weak-hash-sha1 covers: Apache Commons Codec
    fun raw(data: ByteArray): ByteArray = DigestUtils.sha1(data) // expect-finding: kt.weak-hash-sha1 covers: Apache Commons Codec
    fun legacy(data: String): String = DigestUtils.shaHex(data) // expect-finding: kt.weak-hash-sha1 covers: Apache Commons Codec

    // Hardened: SHA-256 / SHA-512.
    fun hexSafe(data: ByteArray): String = DigestUtils.sha256Hex(data)
    fun rawSafe(data: ByteArray): ByteArray = DigestUtils.sha512(data)
    // A non-DigestUtils receiver with a sha1 method.
    fun other(data: ByteArray): String = gitObjects.sha1Hex(data)
}
