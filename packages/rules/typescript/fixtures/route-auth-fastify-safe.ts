// scanx-fixture-ignore: *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates route-missing-authz and route-unauthenticated)
// Depth parity (phase 5): a global Fastify auth hook guards every route (hardened).
import Fastify from "fastify";
const fastify = Fastify();
fastify.addHook("onRequest", async (request: any, reply: any) => {
  await request.jwtVerify();
});
fastify.post("/transfer", async (request: any, reply: any) => reply.send({ ok: true }));
fastify.get("/admin/users", async (request: any, reply: any) => reply.send([]));
