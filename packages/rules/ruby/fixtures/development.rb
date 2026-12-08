require "active_support/core_ext/integer/time"

# config/environments/development.rb: local-only settings stay silent.
Rails.application.configure do
  config.cache_classes = false
  config.eager_load = false
  config.consider_all_requests_local = true
  config.force_ssl = false
  config.hosts.clear
  config.hosts << /.*/
  config.action_cable.disable_request_forgery_protection = true
  config.action_cable.allowed_request_origins = [/.*/]
  config.middleware.use BetterErrors::Middleware
  config.web_console.allowed_ips = "0.0.0.0/0"
  config.action_dispatch.cookies_same_site_protection = :lax
end
