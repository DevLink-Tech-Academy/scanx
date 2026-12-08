import java.net.URL;

class Ssrf {
  void vulnerable(javax.servlet.http.HttpServletRequest request) throws Exception {
    URL u = new URL(request.getParameter("u")); // expect-finding: java.ssrf  covers: java.net.URL
  }
  void safe() throws Exception {
    URL u = new URL("https://example.com");
  }
  // Depth: java.net.http HttpClient.
  void jdkClient(@RequestParam("u") String url) throws Exception {
    HttpRequest req = HttpRequest.newBuilder(URI.create(url)).build(); // expect-finding: java.ssrf  covers: java.net.http HttpClient
    HttpRequest req2 = HttpRequest.newBuilder().uri(URI.create(url)).GET().build(); // expect-finding: java.ssrf
  }
  void jdkClientSafe(@RequestParam("u") String url) throws Exception {
    HttpRequest req = HttpRequest.newBuilder(URI.create("https://api.example.com/items")).build();
    HttpRequest req2 = HttpRequest.newBuilder().uri(URI.create("https://api.example.com/items")).GET().build();
  }
  // Depth: Apache HttpClient (classic + fluent).
  void apache(javax.servlet.http.HttpServletRequest request) throws Exception {
    String url = request.getParameter("u");
    HttpGet get = new HttpGet(url); // expect-finding: java.ssrf  covers: Apache HttpClient
    HttpPost post = new HttpPost(url); // expect-finding: java.ssrf
    Request.Get(url).execute(); // expect-finding: java.ssrf
  }
  void apacheSafe() throws Exception {
    HttpGet get = new HttpGet("https://api.example.com/items");
    Request.Get("https://api.example.com/items").execute();
  }
  // Depth: OkHttp.
  void okhttp(@RequestParam("u") String url) {
    Request r = new Request.Builder().url(url).build(); // expect-finding: java.ssrf  covers: OkHttp
  }
  void okhttpSafe(@RequestParam("u") String url) {
    Request r = new Request.Builder().url("https://api.example.com/items").build();
  }
  // Depth: Spring RestTemplate.
  void rest(@RequestParam("u") String url, RestTemplate restTemplate) {
    restTemplate.getForObject(url, String.class); // expect-finding: java.ssrf  covers: Spring RestTemplate
    restTemplate.exchange(url, HttpMethod.GET, null, String.class); // expect-finding: java.ssrf
    this.restTemplate.postForEntity(url, null, String.class); // expect-finding: java.ssrf
  }
  // Hardened: a constant URL; and an ordinary exchange() / set() is not an HTTP client.
  void restSafe(@RequestParam("u") String url, RestTemplate restTemplate, Exchanger exchanger, java.util.List<String> recent) {
    restTemplate.getForObject("https://api.example.com/items", String.class);
    exchanger.exchange(url, 5, null);
    recent.set(0, url);
  }
  // Depth: Spring WebClient.
  void webClient(@RequestParam("u") String url, WebClient webClient) {
    WebClient c = WebClient.create(url); // expect-finding: java.ssrf  covers: Spring WebClient
    webClient.get().uri(url).retrieve(); // expect-finding: java.ssrf
    WebClient b = WebClient.builder().baseUrl(url).build(); // expect-finding: java.ssrf
  }
  void webClientSafe(@RequestParam("id") String id, WebClient webClient, java.util.Map<String, Object> cache) {
    webClient.get().uri("https://api.example.com/items/{id}", id).retrieve();
    Object hit = cache.get(id);
  }
  // FP tuning G1: a target vetted by an egress guard (a private-address check that throws)
  // right before the request; a guard that only checks the scheme vets nothing.
  void egressGuarded(@RequestParam("u") String url, WebClient webClient) {
    requireSafeTarget(url, "proxy");
    webClient.get().uri(url).retrieve();
  }
  void schemeOnly(@RequestParam("u") String url, WebClient webClient) {
    requireHttps(url);
    webClient.get().uri(url).retrieve(); // expect-finding: java.ssrf
  }
  private void requireSafeTarget(String url, String context) {
    java.net.InetAddress[] addresses = java.net.InetAddress.getAllByName(java.net.URI.create(url).getHost());
    for (java.net.InetAddress address : addresses) {
      if (address.isLoopbackAddress() || address.isSiteLocalAddress()) {
        throw new IllegalStateException("refused (" + context + ")");
      }
    }
  }
  private void requireHttps(String url) {
    if (!url.startsWith("https://")) throw new IllegalStateException("https only");
  }
  // A character-class pattern vets an identifier, never a URL: it does not clear SSRF.
  void charClass(@RequestParam("u") String url, WebClient webClient) {
    if (!url.matches("[a-zA-Z0-9:/._-]+")) throw new IllegalArgumentException();
    webClient.get().uri(url).retrieve(); // expect-finding: java.ssrf
  }
  // An egress check that only logs is no guard.
  void logOnly(@RequestParam("u") String url, WebClient webClient) throws Exception {
    logIfInternal(url);
    webClient.get().uri(url).retrieve(); // expect-finding: java.ssrf
  }
  private void logIfInternal(String url) throws Exception {
    java.net.InetAddress a = java.net.InetAddress.getByName(java.net.URI.create(url).getHost());
    if (a.isLoopbackAddress()) { System.out.println("internal"); }
    if (url.length() > 2048) throw new IllegalArgumentException("too long");
  }
}
