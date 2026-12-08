// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
// Depth parity (phase 2): the project registers @fastify/csrf-protection (hardened).
import Fastify from "fastify";
import fastifyCookie from "@fastify/cookie";
import fastifyCsrf from "@fastify/csrf-protection";
const app = Fastify();
app.register(fastifyCookie);
app.register(fastifyCsrf);
app.post("/transfer", async (request: any, reply: any) => reply.send({ ok: true }));
