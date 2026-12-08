// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
// Depth parity (phase 2): a Fastify app with cookie sessions and no @fastify/csrf-protection.
import Fastify from "fastify";
import fastifyCookie from "@fastify/cookie";
const server = Fastify();
server.register(fastifyCookie);
server.post("/transfer", async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.csrf-missing covers: Fastify
server.delete("/account", async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.csrf-missing covers: Fastify
// Per-route guard: the plugin's onRequest hook.
server.post("/profile", { onRequest: server.csrfProtection }, async (request: any, reply: any) => reply.send({ ok: true }));
server.get("/form", async (request: any, reply: any) => reply.send("form"));
// The Fastify docs' own instance name.
const fastify = Fastify();
fastify.post("/checkout", async (request: any, reply: any) => reply.send({ ok: true })); // expect-finding: js.csrf-missing covers: Fastify
