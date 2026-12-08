import java.net.URL;

class CleartextHttp {
  URL remote() throws Exception {
    return new URL("http://api.example.com/items"); // expect-finding: java.cleartext-http  covers: java.net.URL
  }
  // Hardened: TLS, or loopback.
  URL remoteTls() throws Exception {
    return new URL("https://api.example.com/items");
  }
  URL local() throws Exception {
    return new URL("http://localhost:8080/health");
  }
  // Safe: link-local cloud metadata endpoints and the Android emulator host alias.
  URL metadata() throws Exception {
    new URL("http://169.254.169.254/latest/meta-data/");
    new URL("http://metadata.google.internal/computeMetadata/v1/");
    return new URL("http://10.0.2.2:8080/api");
  }
  // Depth: HTTP client APIs.
  Object apache() {
    return new HttpGet("http://api.example.com/items"); // expect-finding: java.cleartext-http  covers: Apache HttpClient
  }
  Object rest(RestTemplate restTemplate) {
    return restTemplate.getForObject("http://api.example.com/items", String.class); // expect-finding: java.cleartext-http  covers: Spring RestTemplate
  }
  Object restTls(RestTemplate restTemplate) {
    return restTemplate.getForObject("https://api.example.com/items", String.class);
  }
  // Phase 4: OkHttp and java.net.http.
  Object okhttp() {
    return new Request.Builder().url("http://api.example.com/items").build(); // expect-finding: java.cleartext-http  covers: OkHttp
  }
  Object okhttpHeader() {
    return new okhttp3.Request.Builder().header("Accept", "application/json").url("http://api.example.com/items").build(); // expect-finding: java.cleartext-http
  }
  Object jdkClient() {
    return HttpRequest.newBuilder(URI.create("http://api.example.com/items")).GET().build(); // expect-finding: java.cleartext-http  covers: java.net.http HttpClient
  }
  Object jdkClientUri() {
    return java.net.http.HttpRequest.newBuilder().uri(URI.create("http://api.example.com/items")).build(); // expect-finding: java.cleartext-http
  }
  // Hardened: https / loopback; an unrelated url(...) and URI.create.
  Object clientsTls(UriComponentsBuilder links) {
    new Request.Builder().url("https://api.example.com/items").build();
    new Request.Builder().url("http://localhost:8080/health").build();
    HttpRequest.newBuilder(URI.create("https://api.example.com/items")).build();
    HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:9000/metrics")).build();
    Object ns = URI.create("http://www.w3.org/2000/svg");
    return links.url("http://docs.example.com");
  }
}
