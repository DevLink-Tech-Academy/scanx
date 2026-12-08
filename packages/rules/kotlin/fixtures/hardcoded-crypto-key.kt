import javax.crypto.spec.SecretKeySpec

class HardcodedCryptoKey {
    fun literal() {
        SecretKeySpec("0123456789abcdef".toByteArray(), "AES") // expect-finding: kt.hardcoded-crypto-key covers: javax.crypto SecretKeySpec
    }

    // Hardened: key from the keystore.
    fun fromStore(key: ByteArray) {
        SecretKeySpec(key, "AES")
    }
}
