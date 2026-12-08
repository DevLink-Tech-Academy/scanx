import javax.net.ssl.SSLContext

class WeakTlsVersion {
    fun legacy() {
        SSLContext.getInstance("TLSv1.1") // expect-finding: kt.weak-tls-version covers: SSLContext
    }

    // Hardened: TLS 1.2+.
    fun modern() {
        SSLContext.getInstance("TLSv1.2")
    }
}

// Depth phase 4: OkHttp ConnectionSpec.
class OkHttpTls {
    fun legacy() = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0).build() // expect-finding: kt.weak-tls-version covers: OkHttp
    fun legacy11() = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_1).build() // expect-finding: kt.weak-tls-version covers: OkHttp

    // Hardened: TLS 1.2+.
    fun modern() = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
        .build()
}
