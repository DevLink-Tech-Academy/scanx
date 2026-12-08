require "net/http"
require "open-uri"

Rails.application.configure do
  config.force_ssl = false # expect-finding: rb.cleartext-http  covers: config.force_ssl
  config.force_ssl = true
  config.ssl_options = { hsts: { subdomains: true } }
end

class PartnerClient
  def fetch
    Net::HTTP.get(URI("http://partner.example.com/feed")) # expect-finding: rb.cleartext-http  covers: Net::HTTP
    Net::HTTP.get_response(URI.parse("http://partner.example.com/feed")) # expect-finding: rb.cleartext-http  covers: Net::HTTP
    Net::HTTP.post_form(URI("http://partner.example.com/hook"), "a" => "b") # expect-finding: rb.cleartext-http  covers: Net::HTTP
    http = Net::HTTP.new("partner.example.com", 443)
    http.use_ssl = false # expect-finding: rb.cleartext-http  covers: Net::HTTP
    http.use_ssl = true
    HTTParty.get("http://partner.example.com/api/orders") # expect-finding: rb.cleartext-http  covers: HTTParty
    HTTParty.post("http://partner.example.com/api/orders", body: "x") # expect-finding: rb.cleartext-http  covers: HTTParty
    Faraday.new(url: "http://partner.example.com") # expect-finding: rb.cleartext-http  covers: Faraday
    Faraday.get("http://partner.example.com/status") # expect-finding: rb.cleartext-http  covers: Faraday
    RestClient.get("http://partner.example.com/report") # expect-finding: rb.cleartext-http  covers: RestClient
    URI.open("http://partner.example.com/data.csv") # expect-finding: rb.cleartext-http  covers: open-uri
    Excon.get("http://partner.example.com/ping") # expect-finding: rb.cleartext-http  covers: Excon

    # Safe twins: TLS, loopback, the cloud metadata endpoint, a configured URL.
    Net::HTTP.get(URI("https://partner.example.com/feed"))
    Net::HTTP.get(URI("http://localhost:3000/health"))
    Net::HTTP.get(URI("http://127.0.0.1:9200/_cluster/health"))
    Net::HTTP.get(URI("http://169.254.169.254/latest/meta-data/"))
    HTTParty.get("https://partner.example.com/api/orders")
    HTTParty.get(ENV.fetch("PARTNER_URL"))
    Faraday.new(url: "https://partner.example.com")
    RestClient.get("https://partner.example.com/report")
    URI.open("https://partner.example.com/data.csv")
    redirect_to "http://partner.example.com/landing"
    link = "http://partner.example.com/docs"
    link
  end
end
