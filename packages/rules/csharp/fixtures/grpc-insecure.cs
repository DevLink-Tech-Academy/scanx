using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;

namespace Fixtures
{
    public class GrpcInsecure
    {
        public object Plain()
        {
            return new Grpc.Core.Channel("orders:50051", Grpc.Core.ChannelCredentials.Insecure); // expect-finding: cs.grpc-insecure covers: Grpc.Core
        }

        // Hardened: TLS.
        public object Tls(Grpc.Core.ChannelCredentials creds)
        {
            return new Grpc.Core.Channel("orders:50051", creds);
        }

        public object NetClient()
        {
            var a = GrpcChannel.ForAddress("http://orders.internal:5000"); // expect-finding: cs.grpc-insecure covers: Grpc.Net.Client
            return GrpcChannel.ForAddress("https://orders.internal:5001", new GrpcChannelOptions { Credentials = ChannelCredentials.Insecure }); // expect-finding: cs.grpc-insecure covers: Grpc.Net.Client
        }

        // Hardened: https, or plaintext only on loopback (local dev).
        public object NetClientSafe(string address)
        {
            var a = GrpcChannel.ForAddress("https://orders.internal:5001");
            var b = GrpcChannel.ForAddress("http://localhost:5000");
            return GrpcChannel.ForAddress(address);
        }
    }
}
