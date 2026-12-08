package fixtures

import "net/http"

func remote() {
	http.Get("http://api.example.com/items") // expect-finding: go.cleartext-http  covers: net/http
}

// Hardened: TLS, or loopback.
func remoteTLS() {
	http.Get("https://api.example.com/items")
}

func local() {
	http.Get("http://127.0.0.1:8080/health")
}

// Safe: cloud metadata endpoints and the Android emulator host alias.
func metadata() {
	http.Get("http://169.254.169.254/latest/meta-data/")
	http.Get("http://metadata.google.internal/computeMetadata/v1/")
	http.Get("http://10.0.2.2:8080/api")
}

// Depth parity phase 4: resty request chains to a literal http:// URL.
func restyRemote(client *resty.Client) {
	client.R().Get("http://api.example.com/items") // expect-finding: go.cleartext-http  covers: resty
	client.R().SetBody(map[string]string{"a": "b"}).Post("http://api.example.com/items") // expect-finding: go.cleartext-http
}

// Hardened: TLS, or loopback.
func restyRemoteTLS(client *resty.Client) {
	client.R().Get("https://api.example.com/items")
	client.R().Post("http://localhost:8080/items")
}

// Not an HTTP request: a cache Get keyed by a URL string.
func cacheLookup(cache Cache) {
	cache.Get("http://api.example.com/items")
}

type Cache interface{ Get(string) string }
