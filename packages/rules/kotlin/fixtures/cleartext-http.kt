import java.net.URL

class CleartextHttp {
    fun remote() = URL("http://api.example.com/items") // expect-finding: kt.cleartext-http covers: java.net.URL

    // Hardened: TLS, or loopback.
    fun remoteTls() = URL("https://api.example.com/items")

    fun local() = URL("http://localhost:8080/health")

    // Safe: cloud metadata endpoints and the Android emulator host alias.
    fun metadataAws() = URL("http://169.254.169.254/latest/meta-data/")
    fun metadataGcp() = URL("http://metadata.google.internal/computeMetadata/v1/")
    fun emulatorHost() = URL("http://10.0.2.2:8080/api")

    // Depth: OkHttp.
    fun okhttp() = Request.Builder().url("http://api.example.com/items").build() // expect-finding: kt.cleartext-http covers: OkHttp
    fun okhttpTls() = Request.Builder().url("https://api.example.com/items").build()
}

// Depth phase 4: Ktor HttpClient literal URLs.
class KtorCleartext(private val httpClient: HttpClient) {
    suspend fun remote() = httpClient.get("http://api.example.com/items") // expect-finding: kt.cleartext-http covers: Ktor HttpClient
    suspend fun post() = HttpClient(CIO).post("http://api.example.com/items") { setBody("x") } // expect-finding: kt.cleartext-http covers: Ktor HttpClient

    // Hardened: TLS, or loopback.
    suspend fun remoteTls() = httpClient.get("https://api.example.com/items")
    suspend fun local() = httpClient.get("http://localhost:8080/health")
    // A map / cache keyed by an http:// URL is not a request.
    fun cached(cache: Map<String, String>) = cache.get("http://api.example.com/items")
}
