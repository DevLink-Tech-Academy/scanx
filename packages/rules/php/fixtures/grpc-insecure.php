<?php
function client() {
    return new OrdersClient('orders:50051', ['credentials' => Grpc\ChannelCredentials::createInsecure()]); // expect-finding: php.grpc-insecure covers: grpc/grpc
}
// Hardened: TLS credentials.
function clientTls() {
    return new OrdersClient('orders:50051', ['credentials' => Grpc\ChannelCredentials::createSsl()]);
}
