import io.grpc.ManagedChannelBuilder

class GrpcInsecure {
    fun plain() = ManagedChannelBuilder.forAddress("orders", 50051).usePlaintext().build() // expect-finding: kt.grpc-insecure covers: grpc-java

    // Hardened: TLS.
    fun tls() = ManagedChannelBuilder.forAddress("orders", 50051).useTransportSecurity().build()
}
