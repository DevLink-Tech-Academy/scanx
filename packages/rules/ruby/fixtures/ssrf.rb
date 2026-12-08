require "net/http"
require "open-uri"

class FetchController < ApplicationController
  def net_http
    uri = URI(params[:url])
    Net::HTTP.get(uri) # expect-finding: rb.ssrf  covers: Net::HTTP
    Net::HTTP.get_response(URI.parse(params[:url])) # expect-finding: rb.ssrf  covers: Net::HTTP
    Net::HTTP.post_form(URI(params[:hook]), "a" => "b") # expect-finding: rb.ssrf  covers: Net::HTTP
    Net::HTTP.start(uri.host, uri.port) do |http| # expect-finding: rb.ssrf  covers: Net::HTTP
      http.request(Net::HTTP::Get.new(uri.request_uri))
    end
    http = Net::HTTP.new(params[:host], 443) # expect-finding: rb.ssrf  covers: Net::HTTP
    req = Net::HTTP::Get.new(URI(params[:url])) # expect-finding: rb.ssrf  covers: Net::HTTP
    api = Faraday.new(url: params[:api]) # expect-finding: rb.ssrf  covers: Faraday
    api_client = Faraday.new(url: "https://api.example.com")
    api_client.get(params[:target]) # expect-finding: rb.ssrf  covers: Faraday
    http_conn = Faraday.new(url: "https://api.example.com")
    http_conn.post(params[:target]) # expect-finding: rb.ssrf  covers: Faraday
    [req, api]
    http
  end

  def open_uri
    URI.open(params[:url]).read # expect-finding: rb.ssrf  covers: open-uri / URI.open
    open(params[:feed]).read # expect-finding: rb.ssrf  covers: open-uri / URI.open
    URI.parse(params[:url]).open # expect-finding: rb.ssrf  covers: open-uri / URI.open
    URI(params[:url]).read # expect-finding: rb.ssrf  covers: open-uri / URI.open
  end

  def clients
    HTTParty.get(params[:url]) # expect-finding: rb.ssrf  covers: HTTParty
    HTTParty.post("https://#{params[:host]}/hook", body: "x") # expect-finding: rb.ssrf  covers: HTTParty
    Faraday.get(params[:url]) # expect-finding: rb.ssrf  covers: Faraday
    conn = Faraday.new(url: params[:base]) # expect-finding: rb.ssrf  covers: Faraday
    faraday = Faraday.new(url: "https://api.example.com")
    faraday.get(params[:target]) # expect-finding: rb.ssrf  covers: Faraday
    RestClient.get(params[:url]) # expect-finding: rb.ssrf  covers: RestClient
    RestClient::Request.execute(method: :get, url: params[:url]) # expect-finding: rb.ssrf  covers: RestClient
    Excon.get(params[:url]) # expect-finding: rb.ssrf  covers: Excon
    Excon.new(params[:url]).request(method: :get) # expect-finding: rb.ssrf  covers: Excon
    HTTP.get(params[:url]) # expect-finding: rb.ssrf  covers: http.rb
    Typhoeus.get(params[:url]) # expect-finding: rb.ssrf  covers: Typhoeus
    Typhoeus::Request.new(params[:url], method: :get).run # expect-finding: rb.ssrf  covers: Typhoeus
    conn
  end

  # A request-chosen base before the path is still the host.
  def chosen_base
    HTTParty.get("#{params[:base]}/users") # expect-finding: rb.ssrf  covers: HTTParty
    Faraday.get("http://example.com@#{params[:host]}/x") # expect-finding: rb.ssrf  covers: Faraday  expect-finding: rb.cleartext-http
  end

  # Hardened: fixed hosts (request data only in the path or query of a fixed
  # host), connection-relative paths, constants.
  def safe
    Net::HTTP.get(URI("https://api.example.com/users/#{params[:id]}"))
    HTTParty.get("https://api.example.com/search?q=#{params[:q]}")
    Faraday.get("https://api.example.com/items/#{params[:id]}")
    faraday = Faraday.new(url: "https://api.example.com")
    faraday.get("/users/#{params[:id]}")
    RestClient.get("https://api.example.com/status")
    HTTP.get(Rails.configuration.x.status_url)
    Typhoeus.get(ENV.fetch("PARTNER_URL"))
    Redis.new.get(params[:key])
    cache.get(params[:key])
    Sidekiq.redis { |conn| conn.get(params[:k]) }
    redis_conn.get(params[:k])
    db_connection.delete(params[:id])
    Net::HTTP.get(URI(CONFIG_URL))
    HTTParty.get("#{API_BASE}/users/#{params[:id]}")
    Faraday.get("#{ENV["PARTNER_URL"]}/items/#{params[:id]}")
    RestClient.get("#{Rails.configuration.x.partner_url}/orders/#{params[:id]}")
    HTTParty.get("#{@base_url}/search?q=#{params[:q]}")
  end
end
