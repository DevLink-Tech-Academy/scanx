class WebsocketOrigin {
    fun register(registry: org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry) {
        registry.addHandler(handler(), "/ws").setAllowedOrigins("*") // expect-finding: kt.websocket-origin covers: Spring WebSocket
    }

    // Hardened.
    fun registerSafe(registry: org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry) {
        registry.addHandler(handler(), "/ws").setAllowedOrigins("https://app.example.com")
    }

    fun handler(): Any? = null
}
