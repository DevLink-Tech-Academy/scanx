package fixtures

import (
	"net/http"

	"github.com/gin-contrib/cors"
)

func ginCors() cors.Config {
	return cors.Config{AllowAllOrigins: true, AllowCredentials: true} // expect-finding: go.cors-permissive  covers: gin-contrib/cors
}

func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*") // expect-finding: go.cors-permissive  covers: net/http
}

// Hardened.
func handlerSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
}

// Depth parity: rs/cors allow-all handler.
func rsCors(h http.Handler) http.Handler {
	return cors.AllowAll().Handler(h) // expect-finding: go.cors-permissive  covers: rs/cors
}

// Depth parity phase 2: echo CORS middleware (the default config allows every origin).
func echoCors(e *echo.Echo) {
	e.Use(middleware.CORS()) // expect-finding: go.cors-permissive  covers: echo
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"*"}, AllowCredentials: true})) // expect-finding: go.cors-permissive
}

// Hardened: an explicit origin allow-list.
func echoCorsSafe(e *echo.Echo) {
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"https://app.example.com"}}))
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"https://*.example.com"}}))
}
