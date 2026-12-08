using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;

namespace Fixtures
{
    public class CleartextHttp
    {
        public void Remote(WebClient wc, HttpClient hc)
        {
            wc.DownloadString("http://api.example.com/items"); // expect-finding: cs.cleartext-http covers: WebClient
            hc.GetStringAsync("http://api.example.com/users"); // expect-finding: cs.cleartext-http covers: HttpClient
        }

        public void Legacy()
        {
            WebRequest.Create("http://api.example.com/orders"); // expect-finding: cs.cleartext-http covers: WebRequest
            WebRequest.Create("https://api.example.com/orders");
        }

        // Hardened: TLS, or loopback.
        public void RemoteTls(WebClient wc)
        {
            wc.DownloadString("https://api.example.com/items");
            wc.DownloadString("http://localhost:5000/health");
        }

        // Safe: cloud metadata endpoints and the Android emulator host alias.
        public void Metadata(WebClient wc)
        {
            wc.DownloadString("http://169.254.169.254/latest/meta-data/");
            wc.DownloadString("http://metadata.google.internal/computeMetadata/v1/");
            wc.DownloadString("http://10.0.2.2:8080/api");
        }
    }
}
