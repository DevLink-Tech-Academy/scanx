import javax.crypto.spec.IvParameterSpec

class StaticIv {
    fun literal() {
        IvParameterSpec("1234567890123456".toByteArray()) // expect-finding: kt.static-iv covers: javax.crypto IvParameterSpec
    }

    fun zero() {
        IvParameterSpec(ByteArray(16)) // expect-finding: kt.static-iv covers: javax.crypto IvParameterSpec
    }

    // Hardened: random IV.
    fun random(iv: ByteArray) {
        IvParameterSpec(iv)
    }
}

// Depth phase 4: AES-GCM nonce.
class StaticGcmNonce {
    fun literal() = GCMParameterSpec(128, "123456789012".toByteArray()) // expect-finding: kt.static-iv covers: GCMParameterSpec
    fun zero() = GCMParameterSpec(128, ByteArray(12)) // expect-finding: kt.static-iv covers: GCMParameterSpec
    fun bytes() = GCMParameterSpec(128, byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)) // expect-finding: kt.static-iv covers: GCMParameterSpec

    // Hardened: random nonce.
    fun random(nonce: ByteArray) = GCMParameterSpec(128, nonce)
}
