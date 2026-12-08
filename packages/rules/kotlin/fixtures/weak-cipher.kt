import javax.crypto.Cipher

class WeakCipher {
    fun des() {
        Cipher.getInstance("DESede/CBC/PKCS5Padding") // expect-finding: kt.weak-cipher covers: javax.crypto Cipher
    }

    // Hardened: authenticated mode.
    fun gcm() {
        Cipher.getInstance("AES/GCM/NoPadding")
    }
}
