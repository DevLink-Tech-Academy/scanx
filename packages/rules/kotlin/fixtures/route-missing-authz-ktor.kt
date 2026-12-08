// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.routing.*

fun Application.module() {
    routing {
        post("/transfer") { // expect-finding: kt.route-missing-authz covers: Ktor
            call.respondText("ok")
        }
        route("/items") {
            delete("{id}") { // expect-finding: kt.route-missing-authz covers: Ktor
                call.respondText("ok")
            }
        }
        // Guarded: inside authenticate { }.
        authenticate("auth-jwt") {
            put("/account") {
                call.respondText("ok")
            }
            route("/orders") {
                delete {
                    call.respondText("ok")
                }
            }
        }
        // Not state-changing.
        get("/items") {
            call.respondText("ok")
        }
    }
}

// An extension on Route is a routing context too.
fun Route.adminRoutes() {
    patch("/settings") { // expect-finding: kt.route-missing-authz covers: Ktor
        call.respondText("ok")
    }
}

// HTTP CLIENT calls are not routes.
suspend fun send(client: HttpClient) {
    client.post("https://api.example.com/transfer") {
        setBody("x")
    }
    client.delete("https://api.example.com/items/1") { }
}

// A bare post { } outside any routing context is not a route.
fun HttpClient.upload() {
    post("/transfer") {
        setBody("x")
    }
}
