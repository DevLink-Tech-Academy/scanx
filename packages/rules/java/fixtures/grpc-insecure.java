import io.grpc.ManagedChannelBuilder;

class GrpcInsecure {
  Object plain() {
    return ManagedChannelBuilder.forAddress("orders", 50051).usePlaintext().build(); // expect-finding: java.grpc-insecure  covers: grpc-java ManagedChannelBuilder
  }
  // Hardened: TLS (the default).
  Object tls() {
    return ManagedChannelBuilder.forAddress("orders", 50051).useTransportSecurity().build();
  }
  // Depth: the Netty channel builder.
  Object netty() {
    return NettyChannelBuilder.forAddress("orders", 50051).usePlaintext().build(); // expect-finding: java.grpc-insecure  covers: grpc-java NettyChannelBuilder
  }
}

// Phase 4: a server built without transport security.
class GrpcPlainServer {
  Object server(int port, OrderService svc) {
    return ServerBuilder.forPort(port).addService(svc).build(); // expect-finding: java.grpc-insecure  covers: grpc-java ServerBuilder
  }
  Object netty(int port, OrderService svc) {
    return NettyServerBuilder.forPort(port).addService(svc).build(); // expect-finding: java.grpc-insecure
  }
  Object insecureCreds(int port) {
    return Grpc.newServerBuilderForPort(port, InsecureServerCredentials.create()).build(); // expect-finding: java.grpc-insecure
  }
  // Hardened: TLS server credentials / transport security on the builder.
  Object tlsCreds(int port, ServerCredentials creds) {
    return Grpc.newServerBuilderForPort(port, creds).build();
  }
  Object tlsServer(int port, java.io.File cert, java.io.File key, OrderService svc) {
    return ServerBuilder.forPort(port).useTransportSecurity(cert, key).addService(svc).build();
  }
  Object nettyTls(int port, SslContext ssl, OrderService svc) {
    NettyServerBuilder b = NettyServerBuilder.forPort(port);
    b.sslContext(ssl);
    return b.addService(svc).build();
  }
}
