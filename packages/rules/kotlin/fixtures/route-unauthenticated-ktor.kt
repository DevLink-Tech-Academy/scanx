// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.routing.*

fun Application.module() {
    routing {
        get("/admin/users") { // expect-finding: kt.route-unauthenticated covers: Ktor
            call.respondText("ok")
        }
        route("/account") {
            get { // expect-finding: kt.route-unauthenticated covers: Ktor
                call.respondText("ok")
            }
        }
        // Guarded: inside authenticate { }.
        authenticate {
            get("/dashboard") {
                call.respondText("ok")
            }
        }
        // Not sensitive.
        get("/items") {
            call.respondText("ok")
        }
    }
}

// HTTP CLIENT calls are not routes.
suspend fun fetch(client: HttpClient) {
    client.get("https://api.example.com/admin/users") { }
}

// A bare get { } outside any routing context is not a route.
fun HttpClient.profile() {
    get("/profile") { }
}
