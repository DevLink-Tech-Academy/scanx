import WebSocket from "ws";
const open = new WebSocket.Server({ port: 8080 }); // expect-finding: js.websocket-origin covers: ws
// Hardened: the Origin is verified.
const checked = new WebSocket.Server({ port: 8081, verifyClient: (info: any) => info.origin === "https://app.example.com" });
// Depth parity (phase 2): socket.io accepting any origin with no allowRequest check.
declare const httpServer: any, Server: any;
const io = new Server(httpServer, { cors: { origin: "*" } }); // expect-finding: js.websocket-origin covers: socket.io
const ioStandalone = new Server({ cors: { origin: true } }); // expect-finding: js.websocket-origin covers: socket.io
// Hardened: an allow-listed origin, or allowRequest verifies the Origin.
const ioListed = new Server(httpServer, { cors: { origin: ["https://app.example.com"] } });
const ioChecked = new Server(httpServer, { cors: { origin: "*" }, allowRequest: (req: any, cb: any) => cb(null, req.headers.origin === "https://app.example.com") });
