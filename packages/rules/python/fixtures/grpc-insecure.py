import grpc


def client():
    return grpc.insecure_channel("orders:50051")  # expect-finding: py.grpc-insecure covers: grpcio


def serve(server):
    server.add_insecure_port("[::]:50051")  # expect-finding: py.grpc-insecure


# Hardened: TLS channel credentials.
def client_tls(creds):
    return grpc.secure_channel("orders:50051", creds)
