# config/environments/staging.rb / config/application.rb
Rails.application.configure do
  config.action_cable.disable_request_forgery_protection = true # expect-finding: rb.websocket-origin  covers: ActionCable
  config.action_cable.allowed_request_origins = /.*/ # expect-finding: rb.websocket-origin  covers: ActionCable
  config.action_cable.allowed_request_origins = [/https?:\/\/.*/] # expect-finding: rb.websocket-origin  covers: ActionCable
  config.action_cable.allowed_request_origins = [%r{\Ahttps?://.+\z}] # expect-finding: rb.websocket-origin  covers: ActionCable
  # Scheme-only patterns: /http:\/\/*/ is "http:/" then any slashes, so it matches every http origin.
  config.action_cable.allowed_request_origins = [/http:\/\/*/, /https:\/\/*/] # expect-finding: rb.websocket-origin  covers: ActionCable

  # Safe twins: pinned origins, protection on.
  config.action_cable.disable_request_forgery_protection = false
  config.action_cable.allowed_request_origins = ["https://app.example.com", %r{\Ahttps://[a-z]+\.example\.com\z}]
  config.action_cable.allowed_request_origins = [/https?:\/\/.*\.example\.com/]
end

ActionCable.server.config.disable_request_forgery_protection = true # expect-finding: rb.websocket-origin  covers: ActionCable
ActionCable.server.config.allowed_request_origins = ["https://app.example.com"]
