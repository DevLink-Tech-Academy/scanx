class CorsPermissive {
  void mvc(org.springframework.web.servlet.config.annotation.CorsRegistry registry) {
    registry.addMapping("/**").allowedOrigins("*").allowCredentials(true); // expect-finding: java.cors-permissive  covers: Spring CorsRegistry
  }
  void config(org.springframework.web.cors.CorsConfiguration c) {
    c.addAllowedOrigin("*"); // expect-finding: java.cors-permissive  covers: Spring CorsConfiguration
  }
  void servlet(javax.servlet.http.HttpServletResponse resp) {
    resp.setHeader("Access-Control-Allow-Origin", "*"); // expect-finding: java.cors-permissive  covers: Servlet API
  }
  // Hardened: explicit origin.
  void configSafe(org.springframework.web.cors.CorsConfiguration c) {
    c.addAllowedOrigin("https://app.example.com");
  }
}

// Plan 9 Task 4: @CrossOrigin shapes.
@CrossOrigin // expect-finding: java.cors-permissive  covers: Spring @CrossOrigin
class CorsBare {}
@CrossOrigin("*") // expect-finding: java.cors-permissive
class CorsValue {}
@CrossOrigin(origins = "*", maxAge = 3600) // expect-finding: java.cors-permissive
class CorsPair {}
@CrossOrigin(maxAge = 3600, originPatterns = {"*"}) // expect-finding: java.cors-permissive
class CorsPatterns {}
// Hardened: explicit origins.
@CrossOrigin(origins = "https://app.example.com")
class CorsSafe {}
@CrossOrigin(origins = {"https://a.example.com"}, maxAge = 3600)
class CorsSafeList {}
