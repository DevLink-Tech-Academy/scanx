require "active_support/core_ext/integer/time"

# config/environments/production.rb that never turns on force_ssl: cookies and
# requests travel over plain HTTP unless a proxy enforces TLS.
Rails.application.configure do # expect-finding: rb.cleartext-http-production  covers: production.rb without force_ssl
  config.cache_classes = true
  config.eager_load = true
  config.consider_all_requests_local = true # expect-finding: rb.debug-enabled  covers: consider_all_requests_local
  config.action_controller.perform_caching = true
  # config.force_ssl = true
  config.log_level = :info
  config.hosts.clear # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.action_cable.allowed_request_origins = [/.*/] # expect-finding: rb.websocket-origin  covers: ActionCable
end
