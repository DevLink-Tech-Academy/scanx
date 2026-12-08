package fixtures

import (
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{ // expect-finding: go.websocket-origin  covers: gorilla/websocket
	ReadBufferSize: 1024,
	CheckOrigin:    func(r *http.Request) bool { return true },
}

// Hardened: the default same-origin check.
var safeUpgrader = websocket.Upgrader{ReadBufferSize: 1024}

// Depth parity phase 2: coder/websocket (nhooyr) accept options.
func acceptAny(w http.ResponseWriter, r *http.Request) {
	websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // expect-finding: go.websocket-origin  covers: coder/websocket
	websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}}) // expect-finding: go.websocket-origin
}

// Hardened: the default same-origin check, or an explicit origin allow-list.
func acceptChecked(w http.ResponseWriter, r *http.Request) {
	websocket.Accept(w, r, nil)
	websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: false})
	websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"app.example.com", "*.example.com"}})
}
