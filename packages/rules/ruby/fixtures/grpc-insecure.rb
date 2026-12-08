require "grpc"

class OrdersClient
  def stub
    Orders::OrderService::Stub.new("orders.internal:50051", :this_channel_is_insecure) # expect-finding: rb.grpc-insecure  covers: grpc Stub
  end

  def secure_stub
    creds = GRPC::Core::ChannelCredentials.new(File.read("ca.pem"))
    Orders::OrderService::Stub.new("orders.internal:50051", creds)
  end
end

server = GRPC::RpcServer.new
server.add_http2_port("0.0.0.0:50051", :this_port_is_insecure) # expect-finding: rb.grpc-insecure  covers: grpc RpcServer
server.add_http2_port("0.0.0.0:50052", GRPC::Core::ServerCredentials.new(nil, [{ private_key: key, cert_chain: cert }], false))
server.run_till_terminated
