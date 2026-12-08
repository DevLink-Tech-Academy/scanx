import * as grpc from "@grpc/grpc-js";
function client(Svc: any) {
  return new Svc("orders:50051", grpc.credentials.createInsecure()); // expect-finding: js.grpc-insecure covers: @grpc/grpc-js
}
function serve(server: any) {
  server.bindAsync("0.0.0.0:50051", grpc.ServerCredentials.createInsecure(), () => {}); // expect-finding: js.grpc-insecure
}
// Hardened: TLS credentials.
function clientTls(Svc: any, ca: Buffer) {
  return new Svc("orders:50051", grpc.credentials.createSsl(ca));
}
