class ApiController < ApplicationController
  def cors
    response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"] # expect-finding: rb.cors-reflection  covers: response.headers
    headers["Access-Control-Allow-Origin"] = request.origin # expect-finding: rb.cors-reflection  covers: response.headers
    response.set_header("Access-Control-Allow-Origin", request.env["HTTP_ORIGIN"]) # expect-finding: rb.cors-reflection  covers: response.headers
    headers["Access-Control-Allow-Origin"] = params[:origin] # expect-finding: rb.cors-reflection  covers: response.headers
    response.headers["Access-Control-Allow-Origin"] = request.headers["origin"] # expect-finding: rb.cors-reflection  covers: response.headers
    response.headers["Access-Control-Allow-Origin"] = request.headers["HTTP_ORIGIN"] # expect-finding: rb.cors-reflection  covers: response.headers
  end
end

before do
  headers "Access-Control-Allow-Origin" => request.env["HTTP_ORIGIN"] # expect-finding: rb.cors-reflection  covers: Sinatra headers
  response["Access-Control-Allow-Origin"] = request.env["HTTP_ORIGIN"] # expect-finding: rb.cors-reflection  covers: Sinatra headers
end

class OutboundCorsController < ApplicationController
  # An outbound request's header hash.
  def relay
    headers = {}
    headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
    HTTParty.get("https://api.example.com/echo", headers: headers)
  end
end

class SafeApiController < ApplicationController
  ALLOWED = %w[https://app.example.com].freeze

  # Hardened: a fixed origin, an allowlisted lookup, the origin elsewhere.
  def cors
    response.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    response.headers["Access-Control-Allow-Origin"] = ALLOWED.first
    response.headers["Vary"] = "Origin"
    Rails.logger.info("origin #{request.origin}")
  end
end
