import android.content.Intent
import java.net.URL

class Ssrf {
    // Vulnerable: user-controlled URL opened server-side / by the app.
    fun fetch(intent: Intent): String {
        val target = intent.getStringExtra("url")
        return URL(target).readText() // expect-finding: kt.ssrf covers: java.net.URL
    }

    fun okhttp(intent: Intent, client: OkHttpClient) {
        val target = intent.getStringExtra("url")
        client.newCall(Request.Builder().url(target).build()) // expect-finding: kt.ssrf covers: OkHttp
    }

    // Hardened: fixed URL.
    fun fixed(): String {
        return URL("https://api.example.com/status").readText()
    }
}

// Depth phase 2: Ktor HttpClient, Spring RestTemplate and WebClient.
class SsrfClients(
    private val httpClient: HttpClient,
    private val restTemplate: RestTemplate,
    private val webClient: WebClient,
    private val cache: MutableMap<String, String>,
) {
    suspend fun ktor(call: ApplicationCall) {
        val target = call.parameters["url"]
        httpClient.get(target) // expect-finding: kt.ssrf covers: Ktor HttpClient
        httpClient.request(target) { method = HttpMethod.Post } // expect-finding: kt.ssrf covers: Ktor HttpClient
    }

    // Hardened: fixed URL; an ordinary map's get with request data.
    suspend fun ktorSafe(call: ApplicationCall) {
        httpClient.get("https://api.example.com/status")
        cache.get(call.parameters["url"])
    }

    fun rest(request: HttpServletRequest) {
        val target = request.getParameter("url")
        restTemplate.getForObject(target, String::class.java) // expect-finding: kt.ssrf covers: Spring RestTemplate
        restTemplate.exchange(target, HttpMethod.GET, null, String::class.java) // expect-finding: kt.ssrf covers: Spring RestTemplate
    }

    // Hardened: fixed URL, request data only as a URI variable.
    fun restSafe(request: HttpServletRequest) {
        restTemplate.getForObject("https://api.example.com/items/{id}", String::class.java, request.getParameter("id"))
    }

    fun web(request: HttpServletRequest) {
        val target = request.getParameter("url")
        webClient.get().uri(target).retrieve() // expect-finding: kt.ssrf covers: Spring WebClient
        WebClient.create(target) // expect-finding: kt.ssrf covers: Spring WebClient
    }

    // Hardened: fixed URL template, request data only as a URI variable.
    fun webSafe(request: HttpServletRequest) {
        webClient.get().uri("https://api.example.com/items/{id}", request.getParameter("id")).retrieve()
    }
}

// Hardened: a Jedis cache client named `client` — get is a key lookup, not a request.
class CacheCtl(private val client: Jedis) {
    fun show(call: ApplicationCall): String? {
        val key = call.parameters["key"]
        return client.get(key)
    }
}
