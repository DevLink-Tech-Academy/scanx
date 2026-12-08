import javax.servlet.http.*;

class CorsReflection {
  void reflect(HttpServletRequest request, HttpServletResponse response) {
    response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin")); // expect-finding: java.cors-reflection  covers: Servlet API
  }
  // Hardened: fixed origin.
  void fixed(HttpServletResponse response) {
    response.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
  }
  // Depth: Spring CorsConfiguration built from the request's Origin.
  CorsConfiguration springCors(HttpServletRequest request) {
    CorsConfiguration config = new CorsConfiguration();
    config.addAllowedOrigin(request.getHeader("Origin")); // expect-finding: java.cors-reflection  covers: Spring CorsConfiguration
    return config;
  }
  CorsConfiguration springCorsList(HttpServletRequest request) {
    String origin = request.getHeader("Origin");
    CorsConfiguration config = new CorsConfiguration();
    config.setAllowedOrigins(List.of(origin)); // expect-finding: java.cors-reflection
    return config;
  }
  // Hardened: configured origins.
  CorsConfiguration springCorsFixed() {
    CorsConfiguration config = new CorsConfiguration();
    config.addAllowedOrigin("https://app.example.com");
    config.setAllowedOrigins(List.of("https://app.example.com"));
    return config;
  }
}
