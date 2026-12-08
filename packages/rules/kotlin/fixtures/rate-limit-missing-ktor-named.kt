// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
// Final review I2: a RateLimit install with only NAMED limiters guards just the routes inside
// rateLimit(name) { } — it is not a global limiter, so an unwrapped login route still reports.
import io.ktor.server.application.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.routing.*
import kotlin.time.Duration.Companion.seconds

fun Application.module() {
    install(RateLimit) {
        register(RateLimitName("public")) {
            rateLimiter(limit = 100, refillPeriod = 60.seconds)
        }
    }
    routing {
        post("/login") { // expect-finding: kt.rate-limit-missing
            call.respondText("ok")
        }
    }
}
