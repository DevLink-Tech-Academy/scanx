using System.Net;
using System.Net.Http;

namespace Fixtures
{
    class Ssrf
    {
        // Vulnerable: a user-controlled URL reaches an outbound WebClient request.
        void Vulnerable(WebClient wc)
        {
            string url;
            url = Request.QueryString["u"];
            wc.DownloadString(url); // expect-finding: cs.ssrf covers: WebClient
        }

        // Vulnerable: the same shape via HttpClient's async GetStringAsync.
        void VulnerableHttpClient(HttpClient hc)
        {
            string url;
            url = Request.Form["u"];
            hc.GetStringAsync(url); // expect-finding: cs.ssrf covers: HttpClient
        }

        // Hardened: a fixed, in-house endpoint — no user-controlled URL ever
        // reaches the outbound request.
        void Safe(WebClient wc)
        {
            wc.DownloadString("https://internal.example.com/health");
        }

        // Phase 2: HttpClient request methods.
        async Task HttpClientMethods(HttpClient httpClient, HttpClient _httpClient)
        {
            string url;
            url = Request.Query["u"];
            await httpClient.GetAsync(url); // expect-finding: cs.ssrf covers: HttpClient GetAsync/PostAsync/SendAsync
            await _httpClient.PostAsync(new Uri(url), null); // expect-finding: cs.ssrf covers: HttpClient GetAsync/PostAsync/SendAsync
            await httpClient.GetByteArrayAsync(url); // expect-finding: cs.ssrf covers: HttpClient GetAsync/PostAsync/SendAsync
            var msg = new HttpRequestMessage(HttpMethod.Get, url);
            await httpClient.SendAsync(msg); // expect-finding: cs.ssrf covers: HttpClient GetAsync/PostAsync/SendAsync
        }

        // Hardened: fixed URL; ordinary receivers of the same method names (cache, repository).
        async Task HttpClientSafe(HttpClient httpClient, IDistributedCache cache, IRepository repository)
        {
            string key;
            key = Request.Query["k"];
            await httpClient.GetAsync("https://internal.example.com/health");
            await cache.GetAsync(key);
            await repository.PostAsync(key, null);
            await repository.SendAsync(key);
        }

        // Phase 2: WebRequest factories.
        void WebRequestCreate()
        {
            string url;
            url = Request.Query["u"];
            WebRequest.Create(url); // expect-finding: cs.ssrf covers: HttpWebRequest
            var req = (HttpWebRequest)WebRequest.CreateHttp(url); // expect-finding: cs.ssrf covers: HttpWebRequest
        }

        void WebRequestSafe()
        {
            WebRequest.Create("https://internal.example.com/health");
        }

        // Phase 2: RestSharp.
        void RestSharpClient()
        {
            string url;
            url = Request.Query["u"];
            var client = new RestClient(url); // expect-finding: cs.ssrf covers: RestSharp
            var request = new RestRequest(url); // expect-finding: cs.ssrf covers: RestSharp
        }

        void RestSharpSafe()
        {
            string id;
            id = Request.Query["id"];
            var client = new RestClient("https://api.example.com");
            var request = new RestRequest("users/{id}");
            request.AddUrlSegment("id", id);
        }

        // Phase 2: Flurl.
        async Task FlurlCalls()
        {
            string url;
            url = Request.Query["u"];
            await url.GetStringAsync(); // expect-finding: cs.ssrf covers: Flurl
            await new Url(url).GetAsync(); // expect-finding: cs.ssrf covers: Flurl
            await url.WithHeader("X-A", "1").GetJsonAsync<Item>(); // expect-finding: cs.ssrf covers: Flurl
            await url.SetQueryParam("a", "1").DeleteAsync(); // expect-finding: cs.ssrf
            await new Flurl.Url(url).PostAsync(null); // expect-finding: cs.ssrf
        }

        async Task FlurlSafe()
        {
            string id;
            id = Request.Query["id"];
            await "https://api.example.com/health".GetStringAsync();
            await new Url("https://api.example.com").AppendPathSegment("items").GetAsync();
        }

        // Hardened: a cache client field named _client and a gRPC client named client —
        // GetAsync / DeleteAsync are key lookups and RPCs, not URL fetches.
        ICacheClient _client;
        async Task CacheAndGrpcClientSafe(Greeter.GreeterClient client)
        {
            string id;
            id = Request.Query["id"];
            await _client.GetAsync(id);
            await _client.DeleteAsync(id);
            await client.GetAsync(new GetRequest { Id = id });
        }

        // Hardened: tainted domain objects whose methods share Flurl's names are not URLs.
        async Task DomainObjectSafe()
        {
            string id;
            id = Request.Query["id"];
            var order = await _repo.FindAsync(id);
            await order.DeleteAsync();
            var msg = BuildMessage(id);
            await msg.SendAsync();
        }
    }
}
