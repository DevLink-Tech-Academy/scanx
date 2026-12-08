package fixtures

import "net/http"

func ssrfVulnerable(r *http.Request) {
	target := r.URL.Query().Get("url")
	http.Get(target) // expect-finding: go.ssrf  covers: net/http
}

// Hardened: a fixed, in-house endpoint — no user-controlled URL reaches the
// outbound request.
func ssrfSafe() {
	http.Get("https://internal.example.com/health")
}

// Depth parity phase 2: net/http request builders and client methods.
func ssrfClient(r *http.Request, httpClient *http.Client) {
	target := r.URL.Query().Get("url")
	req, _ := http.NewRequest("GET", target, nil) // expect-finding: go.ssrf  covers: net/http Client
	httpClient.Do(req)
	http.NewRequestWithContext(r.Context(), http.MethodPost, target, nil) // expect-finding: go.ssrf
	httpClient.Get(target)                                                // expect-finding: go.ssrf
	httpClient.Post(target, "application/json", nil)                      // expect-finding: go.ssrf
	http.DefaultClient.Get(target)                                        // expect-finding: go.ssrf
	http.Head(target)                                                     // expect-finding: go.ssrf
	http.PostForm(target, nil)                                            // expect-finding: go.ssrf
}

// Hardened: constant URLs; a cache / map lookup's Get is not an HTTP request.
func ssrfClientSafe(r *http.Request, client *http.Client, cache *Cache) {
	req, _ := http.NewRequest("GET", "https://internal.example.com/health", nil)
	client.Do(req)
	client.Get("https://internal.example.com/health")
	cache.Get(r.URL.Query().Get("url"))
	client.Post("https://internal.example.com/events", "application/json", nil)
}

// Depth parity phase 2: resty request chains.
func ssrfResty(c *gin.Context, client *resty.Client) {
	target := c.Query("url")
	client.R().Get(target) // expect-finding: go.ssrf  covers: resty
	client.R().SetHeader("Accept", "application/json").Post(target) // expect-finding: go.ssrf
	client.R().Execute("PUT", target)                               // expect-finding: go.ssrf
}

// Hardened: constant resty URL; a query parameter from the request is bound, not the host.
func ssrfRestySafe(c *gin.Context, client *resty.Client, store *Store) {
	client.R().SetQueryParam("q", c.Query("q")).Get("https://api.example.com/search")
	store.R().Get(c.Query("key"))
}

// Hardened: a memcache client named `client` (field or local) — its Get is a
// cache lookup, not an HTTP request. Bare `client` is not an *http.Client name
// (an *http.Client held in a variable named `client` is a known FN).
func ssrfCacheClientSafe(c *gin.Context, s *Server) {
	s.client.Get(c.Query("key"))
	client := memcache.New("127.0.0.1:11211")
	client.Get(c.Query("key"))
}
