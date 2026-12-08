require "net/http"
require "openssl"

class InsecureClients
  def net_http(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE # expect-finding: rb.cert-validation-disabled  covers: Net::HTTP
    http.verify_hostname = false # expect-finding: rb.cert-validation-disabled  covers: Net::HTTP
    Net::HTTP.start(uri.host, uri.port, use_ssl: true, verify_mode: ::OpenSSL::SSL::VERIFY_NONE) do |h| # expect-finding: rb.cert-validation-disabled  covers: Net::HTTP
      h.get(uri.path)
    end
  end

  def openssl
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE # expect-finding: rb.cert-validation-disabled  covers: OpenSSL::SSL
    OpenSSL::SSL::SSLContext::DEFAULT_PARAMS[:verify_mode] = OpenSSL::SSL::VERIFY_NONE # expect-finding: rb.cert-validation-disabled  covers: OpenSSL::SSL
    ctx
  end

  def faraday(url)
    Faraday.new(url: url, ssl: { verify: false }) # expect-finding: rb.cert-validation-disabled  covers: Faraday
    conn = Faraday.new(url: url)
    conn.ssl.verify = false # expect-finding: rb.cert-validation-disabled  covers: Faraday
    conn
  end

  def httparty(url)
    HTTParty.get(url, verify: false) # expect-finding: rb.cert-validation-disabled  covers: HTTParty
    self.class.post(url, body: "x", verify: false) # expect-finding: rb.cert-validation-disabled  covers: HTTParty
  end

  def rest_client(url)
    RestClient::Request.execute(method: :get, url: url, verify_ssl: false) # expect-finding: rb.cert-validation-disabled  covers: RestClient
    RestClient::Resource.new(url, verify_ssl: OpenSSL::SSL::VERIFY_NONE) # expect-finding: rb.cert-validation-disabled  covers: RestClient
  end

  def excon_typhoeus(url)
    Excon.get(url, ssl_verify_peer: false) # expect-finding: rb.cert-validation-disabled  covers: Excon
    Excon.defaults[:ssl_verify_peer] = false # expect-finding: rb.cert-validation-disabled  covers: Excon
    Typhoeus.get(url, ssl_verifypeer: false) # expect-finding: rb.cert-validation-disabled  covers: Typhoeus
    Typhoeus::Request.new(url, ssl_verifyhost: 0) # expect-finding: rb.cert-validation-disabled  covers: Typhoeus
  end

  # Safe twins: verification on (the defaults, spelled out).
  def verified(uri, url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.verify_hostname = true
    Faraday.new(url: url, ssl: { verify: true, ca_file: "/etc/ssl/certs/ca.pem" })
    HTTParty.get(url, verify: true)
    RestClient::Request.execute(method: :get, url: url, verify_ssl: OpenSSL::SSL::VERIFY_PEER)
    Excon.get(url, ssl_verify_peer: true)
    Typhoeus.get(url, ssl_verifypeer: true, ssl_verifyhost: 2)
    validates :email, presence: true, verify: false
    form.submit(verify: false)
  end
end
