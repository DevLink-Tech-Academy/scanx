class WebsocketOrigin {
  void register(org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry registry, Object handler) {
    registry.addHandler(null, "/ws").setAllowedOrigins("*"); // expect-finding: java.websocket-origin  covers: Spring WebSocket
  }
  // Hardened: explicit origin.
  void registerSafe(org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry registry) {
    registry.addHandler(null, "/ws").setAllowedOrigins("https://app.example.com");
  }
  // Depth: STOMP endpoints.
  void stomp(org.springframework.web.socket.config.annotation.StompEndpointRegistry registry) {
    registry.addEndpoint("/ws").setAllowedOrigins("*"); // expect-finding: java.websocket-origin  covers: Spring STOMP
  }
  void stompSafe(org.springframework.web.socket.config.annotation.StompEndpointRegistry registry) {
    registry.addEndpoint("/ws").setAllowedOrigins("https://app.example.com");
  }
}

// Depth: Jakarta WebSocket — a @ServerEndpoint configurator whose origin check accepts everything.
class OpenConfigurator extends ServerEndpointConfig.Configurator {
  @Override public boolean checkOrigin(String originHeaderValue) { // expect-finding: java.websocket-origin  covers: Jakarta WebSocket
    return true;
  }
}

// Hardened: the configurator compares the Origin against an allow-list.
class CheckedConfigurator extends ServerEndpointConfig.Configurator {
  private static final java.util.Set<String> ALLOWED = java.util.Set.of("https://app.example.com");
  @Override
  public boolean checkOrigin(String originHeaderValue) {
    return ALLOWED.contains(originHeaderValue);
  }
}
