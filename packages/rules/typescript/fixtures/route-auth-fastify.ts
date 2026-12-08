// scanx-fixture-ignore: *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates route-missing-authz and route-unauthenticated)
// Depth parity (phase 5): Fastify routes with no onRequest / preHandler auth hook.
import Fastify from "fastify";
import axios from "axios";
const fastify = Fastify();
declare const authenticate: any, verifyJwt: any, validateBody: any;
fastify.post("/transfer", async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.route-missing-authz covers: Fastify
fastify.delete("/items/:id", { schema: { params: {} } }, async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.route-missing-authz covers: Fastify
fastify.get("/admin/users", async (request: any, reply: any) => reply.send([])); // expect-finding: js.route-unauthenticated covers: Fastify
// Guarded per route: a preHandler / onRequest auth hook in the route options.
fastify.post("/orders", { preHandler: authenticate }, async (request: any, reply: any) => reply.send({ ok: true }));
fastify.put("/orders/:id", { onRequest: [fastify.authenticate] }, async (request: any, reply: any) => reply.send({ ok: true }));
fastify.patch("/orders/:id", { preHandler: [validateBody, verifyJwt] }, async (request: any, reply: any) => reply.send({ ok: true }));
fastify.get("/account", { onRequest: fastify.auth([fastify.verifyJWT]) }, async (request: any, reply: any) => reply.send({}));
fastify.get("/items", async (request: any, reply: any) => reply.send([]));
// Final review M8: a body-validation hook whose name mentions a session is not authentication.
declare const validateSessionBody: any;
fastify.post("/carts", { preHandler: validateSessionBody }, async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.route-missing-authz
// An HTTP client call of the same shape is not a route.
async function callOut() {
  await axios.post("/transfer", { amount: 1 });
  await axios.get("/admin/users");
}
