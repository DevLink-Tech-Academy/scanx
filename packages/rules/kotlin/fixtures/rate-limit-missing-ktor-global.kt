// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
// Final review I2: a global Ktor rate limiter (install(RateLimit) { global { ... } })
// throttles every route, so the login route below is not reported.
import io.ktor.server.application.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.routing.*
import kotlin.time.Duration.Companion.seconds

fun Application.module() {
    install(RateLimit) {
        global {
            rateLimiter(limit = 5, refillPeriod = 60.seconds)
        }
    }
    routing {
        post("/login") {
            call.respondText("ok")
        }
    }
}
