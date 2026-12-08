class CorsPermissive {
    fun mvc(registry: org.springframework.web.servlet.config.annotation.CorsRegistry) {
        registry.addMapping("/**").allowedOrigins("*") // expect-finding: kt.cors-permissive covers: Spring MVC CorsRegistry
    }

    fun config(c: org.springframework.web.cors.CorsConfiguration) {
        c.addAllowedOrigin("*") // expect-finding: kt.cors-permissive covers: Spring CorsConfiguration
    }

    // Hardened.
    fun configSafe(c: org.springframework.web.cors.CorsConfiguration) {
        c.addAllowedOrigin("https://app.example.com")
    }
}

// Plan 9 Task 4: @CrossOrigin shapes.
@CrossOrigin // expect-finding: kt.cors-permissive covers: Spring @CrossOrigin
class CorsBare
@CrossOrigin(maxAge = 3600, origins = ["*"]) // expect-finding: kt.cors-permissive covers: Spring @CrossOrigin
class CorsPair
// Hardened: explicit origin.
@CrossOrigin(origins = ["https://app.example.com"])
class CorsSafe

// Depth phase 2: Ktor CORS plugin allowing any host.
fun Application.corsAny() {
    install(CORS) {
        allowMethod(HttpMethod.Put)
        anyHost() // expect-finding: kt.cors-permissive covers: Ktor
    }
}

// Hardened: explicit host allow-list.
fun Application.corsSafe() {
    install(CORS) {
        allowHost("app.example.com", schemes = listOf("https"))
    }
}
