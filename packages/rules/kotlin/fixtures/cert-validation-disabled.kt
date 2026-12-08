import javax.net.ssl.HttpsURLConnection

class CertValidationDisabled {
    fun anyHost() {
        HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true } // expect-finding: kt.cert-validation-disabled covers: HttpsURLConnection
    }

    fun okhttp(builder: okhttp3.OkHttpClient.Builder) {
        builder.hostnameVerifier { _, _ -> true } // expect-finding: kt.cert-validation-disabled covers: OkHttp
    }

    // Hardened: a verifier that checks.
    fun strict(c: HttpsURLConnection, v: javax.net.ssl.HostnameVerifier) {
        c.hostnameVerifier = v
    }
}

// Plan 9 Task 4: empty X509TrustManager.checkServerTrusted.
class TrustAll : javax.net.ssl.X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {} // expect-finding: kt.cert-validation-disabled covers: X509TrustManager
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}
val trustAllObject = object : javax.net.ssl.X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {}
    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) { // expect-finding: kt.cert-validation-disabled covers: X509TrustManager
        // no-op
    }
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}
// Hardened: delegates.
class TrustDelegating(private val d: javax.net.ssl.X509TrustManager) : javax.net.ssl.X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = d.checkClientTrusted(chain, authType)
    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) { d.checkServerTrusted(chain, authType) }
    override fun getAcceptedIssuers(): Array<X509Certificate> = d.acceptedIssuers
}

// Depth: Apache HttpClient.
class ApacheClient {
    fun noop(b: org.apache.http.impl.client.HttpClientBuilder) {
        b.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE) // expect-finding: kt.cert-validation-disabled covers: Apache HttpClient
    }

    // Hardened: the default verifier.
    fun strict(b: org.apache.http.impl.client.HttpClientBuilder) {
        b.setSSLHostnameVerifier(DefaultHostnameVerifier())
    }
}
