import cors from "cors";
function setup(app: any) {
  app.use(cors({ origin: "*", credentials: true })); // expect-finding: js.cors-permissive covers: cors
  app.use(cors({ credentials: true, origin: true })); // expect-finding: js.cors-permissive
}
function handler(req: any, res: any) {
  res.setHeader("Access-Control-Allow-Origin", "*"); // expect-finding: js.cors-permissive covers: express
}
// Hardened: an explicit allow-list.
function setupSafe(app: any) {
  app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
}
// Depth parity (phase 2): socket.io server CORS (allowRequest checks the Origin, so
// websocket-origin stays quiet and this line is cors-permissive's alone).
function socketIo(http: any, checkOrigin: any) {
  return new Server(http, { cors: { origin: "*", credentials: true }, allowRequest: checkOrigin }); // expect-finding: js.cors-permissive covers: socket.io
}
function socketIoReversed(http: any, checkOrigin: any) {
  return new Server(http, { allowRequest: checkOrigin, cors: { credentials: true, origin: true } }); // expect-finding: js.cors-permissive covers: socket.io
}
function socketIoSafe(http: any) {
  return new Server(http, { cors: { origin: ["https://app.example.com"], credentials: true } });
}
function socketIoNoCredentials(http: any, checkOrigin: any) {
  return new Server(http, { cors: { origin: "https://app.example.com" }, allowRequest: checkOrigin });
}
