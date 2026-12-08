import java.security.MessageDigest

class WeakHashMd5 {
    // Vulnerable: MD5 is cryptographically broken.
    fun digest(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("MD5") // expect-finding: kt.weak-hash-md5 covers: java.security.MessageDigest
        return md.digest(data)
    }

    fun qualified() {
        java.security.MessageDigest.getInstance("MD5", "SUN") // expect-finding: kt.weak-hash-md5 covers: java.security.MessageDigest
    }

    // Hardened: SHA-256 instead.
    fun hardened(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(data)
    }
}

// Depth phase 4: Apache Commons Codec DigestUtils.
class CommonsCodecMd5 {
    fun hex(data: ByteArray): String = DigestUtils.md5Hex(data) // expect-finding: kt.weak-hash-md5 covers: Apache Commons Codec
    fun raw(data: ByteArray): ByteArray = DigestUtils.md5(data) // expect-finding: kt.weak-hash-md5 covers: Apache Commons Codec
    fun digest() = org.apache.commons.codec.digest.DigestUtils.getMd5Digest() // expect-finding: kt.weak-hash-md5 covers: Apache Commons Codec

    // Hardened: SHA-256.
    fun hexSafe(data: ByteArray): String = DigestUtils.sha256Hex(data)
    // A non-DigestUtils receiver with an md5 method.
    fun other(data: ByteArray): String = checksums.md5Hex(data)
}
