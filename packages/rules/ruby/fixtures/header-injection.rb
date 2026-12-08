class FilesController < ApplicationController
  def show
    response.headers["Content-Disposition"] = "attachment; filename=#{params[:name]}" # expect-finding: rb.header-injection  covers: response.headers
    response.set_header("X-Request-Tag", request.headers["X-Tag"]) # expect-finding: rb.header-injection  covers: response.headers
    headers["X-Trace"] = params[:trace] # expect-finding: rb.header-injection  covers: headers[]
  end
end

get "/dl" do
  response["X-File"] = params[:f] # expect-finding: rb.header-injection  covers: Sinatra response[]
  headers "X-Custom" => params[:c] # expect-finding: rb.header-injection  covers: Sinatra response[]
end

class OutboundController < ApplicationController
  # A local hash named headers belongs to an outbound request, not the response.
  def proxy
    headers = { "Accept" => "application/json" }
    headers["X-Trace"] = params[:trace]
    HTTParty.get("https://api.example.com/status", headers: headers)
  end
end

class SafeFilesController < ApplicationController
  # Hardened: fixed values, numeric ids, URL-encoded values; the CORS origin
  # header is rb.cors-reflection's.
  def show
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Item"] = params[:id].to_i.to_s
    headers["X-Next"] = ERB::Util.url_encode(params[:next])
    response.headers["Content-Disposition"] = "attachment; filename=#{CGI.escape(params[:name])}"
    response.headers["X-Request-Id"] = request.request_id
  end
end
