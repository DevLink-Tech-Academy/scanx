package fixtures

import (
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func dialLegacy() {
	grpc.Dial("orders:50051", grpc.WithInsecure()) // expect-finding: go.grpc-insecure  covers: grpc-go
}

func dial() {
	grpc.Dial("orders:50051", grpc.WithTransportCredentials(insecure.NewCredentials())) // expect-finding: go.grpc-insecure  covers: grpc-go
}

// Hardened: TLS transport credentials.
func dialTLS(creds grpc.DialOption) {
	grpc.Dial("orders:50051", creds)
}
