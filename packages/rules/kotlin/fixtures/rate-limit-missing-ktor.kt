// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
import io.ktor.server.application.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.routing.*

fun Application.module() {
    routing {
        post("/login") { // expect-finding: kt.rate-limit-missing covers: Ktor
            call.respondText("ok")
        }
        // Throttled: inside rateLimit { }.
        rateLimit(RateLimitName("auth")) {
            post("/reset") {
                call.respondText("ok")
            }
        }
        // Not an authentication route.
        post("/items") {
            call.respondText("ok")
        }
    }
}

// HTTP CLIENT calls are not routes.
suspend fun signIn(client: HttpClient) {
    client.post("https://api.example.com/login") { setBody("x") }
}
