package fixtures

import "net/http"

func setSession(w http.ResponseWriter, v string) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: v, HttpOnly: true, Secure: false}) // expect-finding: go.insecure-cookie  covers: net/http
	http.SetCookie(w, &http.Cookie{Name: "pref", Value: v, HttpOnly: false}) // expect-finding: go.insecure-cookie
}

func ginCookie(c Ctx, v string) {
	c.SetCookie("sid", v, 3600, "/", "", false, true) // expect-finding: go.insecure-cookie  covers: gin
}

// Hardened.
func setSessionSafe(w http.ResponseWriter, v string) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: v, HttpOnly: true, Secure: true})
}

type Ctx interface{ SetCookie(string, string, int, string, string, bool, bool) }


// Plan 12 Task 6: cookies without HttpOnly (the zero value is false).
func cookieDefaults(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "prefs", Value: "dark"}) // expect-finding: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v", HttpOnly: true, Secure: true})
}

// Clearing a cookie (empty value).
func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", MaxAge: -1})
}

// Depth parity phase 4: gorilla/sessions store options with a flag switched off.
func gorillaStore(store *sessions.CookieStore) {
	store.Options = &sessions.Options{Path: "/", MaxAge: 3600, HttpOnly: false, Secure: true} // expect-finding: go.insecure-cookie  covers: gorilla/sessions
	store.Options = &sessions.Options{Path: "/", HttpOnly: true, Secure: false} // expect-finding: go.insecure-cookie
}

// Hardened.
func gorillaStoreSafe(store *sessions.CookieStore) {
	store.Options = &sessions.Options{Path: "/", MaxAge: 3600, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}
