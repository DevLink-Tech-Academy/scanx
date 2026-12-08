require "net/http"
require "openssl"

class LegacyTls
  def openssl
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.ssl_version = :TLSv1 # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    ctx.ssl_version = "SSLv3" # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    ctx.min_version = OpenSSL::SSL::TLS1_VERSION # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    ctx.max_version = :TLS1_1 # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    OpenSSL::SSL::SSLContext.new(:TLSv1_1) # expect-finding: rb.weak-tls-version  covers: OpenSSL::SSL::SSLContext
    ctx
  end

  def net_http(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.ssl_version = :TLSv1 # expect-finding: rb.weak-tls-version  covers: Net::HTTP
    http.min_version = :TLS1 # expect-finding: rb.weak-tls-version  covers: Net::HTTP
    http
  end

  def clients(url)
    Faraday.new(url: url, ssl: { version: :TLSv1 }) # expect-finding: rb.weak-tls-version  covers: Faraday
    Faraday.new(url: url, ssl: { min_version: :TLS1_1 }) # expect-finding: rb.weak-tls-version  covers: Faraday
    HTTParty.get(url, ssl_version: :SSLv3) # expect-finding: rb.weak-tls-version  covers: HTTParty
    RestClient::Request.execute(method: :get, url: url, ssl_version: "TLSv1") # expect-finding: rb.weak-tls-version  covers: RestClient
  end

  # Safe twins: TLS 1.2+.
  def modern(uri, url)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx.ssl_version = :TLSv1_2
    ctx.max_version = :TLS1_3
    OpenSSL::SSL::SSLContext.new(:TLSv1_2)
    http = Net::HTTP.new(uri.host, uri.port)
    http.min_version = :TLS1_2
    Faraday.new(url: url, ssl: { min_version: :TLS1_2 })
    HTTParty.get(url, ssl_version: :TLSv1_2)
    api_version = :v1
    [ctx, http, api_version]
  end
end
