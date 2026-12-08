class PasswordResetsController < ApplicationController
  def create
    ActionMailer::Base.default_url_options[:host] = request.host # expect-finding: rb.host-header-injection  covers: default_url_options[:host]
    default_url_options[:host] = request.headers["X-Forwarded-Host"] # expect-finding: rb.host-header-injection  covers: default_url_options[:host]
    Rails.application.routes.default_url_options = { host: request.host_with_port } # expect-finding: rb.host-header-injection  covers: default_url_options = { host: }
  end

  def links
    url_for(controller: "resets", action: "edit", host: request.host) # expect-finding: rb.host-header-injection  covers: url_for(host:)
    edit_password_reset_url(@token, host: request.env["HTTP_HOST"]) # expect-finding: rb.host-header-injection  covers: *_url(host:)
  end

  def more_hosts
    default_url_options[:host] = request.x_forwarded_host # expect-finding: rb.host-header-injection  covers: default_url_options[:host]
    default_url_options[:host] = request.raw_host_with_port # expect-finding: rb.host-header-injection  covers: default_url_options[:host]
    url_for(host: request.authority) # expect-finding: rb.host-header-injection  covers: url_for(host:)
    url_for(host: request.headers["HTTP_HOST"]) # expect-finding: rb.host-header-injection  covers: url_for(host:)
    url_for(host: request.headers["HTTP_X_FORWARDED_HOST"]) # expect-finding: rb.host-header-injection  covers: url_for(host:)
    url_for(host: request.headers["x-forwarded-host"]) # expect-finding: rb.host-header-injection  covers: url_for(host:)
    url_for(host: request.headers["host"]) # expect-finding: rb.host-header-injection  covers: url_for(host:)
  end

  # Hardened: configured hosts; request data that is not the host.
  def safe
    ActionMailer::Base.default_url_options[:host] = ENV.fetch("APP_HOST")
    default_url_options[:host] = Rails.configuration.x.host
    Rails.application.routes.default_url_options = { host: "app.example.com" }
    url_for(controller: "resets", action: "edit", host: Rails.configuration.x.host)
    edit_password_reset_url(params[:token], host: "app.example.com")
    url_for(controller: "resets", action: "edit", id: params[:id])
  end
end
