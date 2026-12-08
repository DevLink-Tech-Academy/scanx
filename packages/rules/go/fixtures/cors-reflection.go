package fixtures

import "net/http"

func reflect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin")) // expect-finding: go.cors-reflection  covers: net/http
}

// Hardened: fixed origin.
func fixed(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
}

// Depth parity phase 2: gin reflects the Origin header.
func reflectGin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", c.GetHeader("Origin")) // expect-finding: go.cors-reflection  covers: gin
}

// Hardened: fixed gin origin.
func fixedGin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "https://app.example.com")
}

// Depth parity phase 2: an AllowOriginFunc that accepts every origin makes the
// middleware echo the request's Origin back.
func rsCorsReflect(h http.Handler) http.Handler {
	return cors.New(cors.Options{AllowOriginFunc: func(origin string) bool { return true }, AllowCredentials: true}).Handler(h) // expect-finding: go.cors-reflection  covers: rs/cors
}

func ginCorsReflect() cors.Config {
	return cors.Config{AllowOriginFunc: func(origin string) bool { return true }, AllowCredentials: true} // expect-finding: go.cors-reflection  covers: gin-contrib/cors
}

// Hardened: the origin function checks an allow-list.
func rsCorsChecked(h http.Handler) http.Handler {
	return cors.New(cors.Options{AllowOriginFunc: func(origin string) bool { return origin == "https://app.example.com" }}).Handler(h)
}

func ginCorsChecked() cors.Config {
	return cors.Config{AllowOriginFunc: func(origin string) bool { return allowed[origin] }}
}
