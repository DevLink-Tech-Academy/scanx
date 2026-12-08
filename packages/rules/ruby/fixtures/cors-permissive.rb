# config/initializers/cors.rb (rack-cors)
Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins "*" # expect-finding: rb.cors-permissive  covers: rack-cors
    resource "*", headers: :any, methods: [:get, :post], credentials: true
  end

  allow do
    origins /.*/ # expect-finding: rb.cors-permissive  covers: rack-cors
    resource "/api/*", headers: :any, methods: :any, credentials: true
  end

  allow do
    origins { |source, env| true } # expect-finding: rb.cors-permissive  covers: rack-cors
    resource "*", headers: :any, credentials: true
  end

  allow do
    origins "https://app.example.com", "*" # expect-finding: rb.cors-permissive  covers: rack-cors
    resource "*", headers: :any, methods: :any, credentials: true
  end

  # Safe twins: a public, credential-less API; a pinned origin with credentials.
  allow do
    origins "*"
    resource "/public/*", headers: :any, methods: [:get]
  end

  allow do
    origins "https://app.example.com"
    resource "*", headers: :any, methods: :any, credentials: true
  end

  allow do
    origins { |source, env| ALLOWED_ORIGINS.include?(source) }
    resource "*", headers: :any, credentials: true
  end

  allow do
    origins "*"
    resource "*", headers: :any, credentials: false
  end
end

class ApiController < ApplicationController
  def index
    response.headers["Access-Control-Allow-Origin"] = "*" # expect-finding: rb.cors-permissive  covers: manual header
    headers["Access-Control-Allow-Origin"] = "*" # expect-finding: rb.cors-permissive  covers: manual header
    response.set_header("Access-Control-Allow-Origin", "*") # expect-finding: rb.cors-permissive  covers: manual header
    response.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    response.headers["Access-Control-Allow-Methods"] = "*"
    render json: {}
  end
end
