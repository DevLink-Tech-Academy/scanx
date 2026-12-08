class EmbedController < ApplicationController
  after_action :allow_iframe

  private

  def allow_iframe
    response.headers.delete("X-Frame-Options") # expect-finding: rb.clickjacking-disabled  covers: response headers
    response.headers.delete "X-Frame-Options" # expect-finding: rb.clickjacking-disabled  covers: response headers
    headers.except!("X-Frame-Options") # expect-finding: rb.clickjacking-disabled  covers: response headers
    response.headers["X-Frame-Options"] = "ALLOWALL" # expect-finding: rb.clickjacking-disabled  covers: response headers
    response.headers["X-Powered-By"] = nil
    response.headers.delete("X-Powered-By")
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
  end
end

# config/application.rb
Rails.application.config.action_dispatch.default_headers.delete("X-Frame-Options") # expect-finding: rb.clickjacking-disabled  covers: default_headers
Rails.application.config.action_dispatch.default_headers = { # expect-finding: rb.clickjacking-disabled  covers: default_headers
  "X-Content-Type-Options" => "nosniff",
  "X-XSS-Protection" => "0"
}
Rails.application.config.action_dispatch.default_headers.merge!("X-Frame-Options" => "ALLOWALL") # expect-finding: rb.clickjacking-disabled  covers: default_headers

# Safe twins: X-Frame-Options kept, or framing governed by CSP frame-ancestors.
Rails.application.config.action_dispatch.default_headers = {
  "X-Frame-Options" => "SAMEORIGIN",
  "X-Content-Type-Options" => "nosniff"
}
Rails.application.config.action_dispatch.default_headers.merge!("Referrer-Policy" => "strict-origin")
Rails.application.config.action_dispatch.default_headers = Rails.application.config.action_dispatch.default_headers.merge("X-Frame-Options" => "DENY")

# config/initializers/content_security_policy.rb
Rails.application.config.content_security_policy do |policy|
  policy.frame_ancestors "*" # expect-finding: rb.clickjacking-disabled  covers: CSP frame_ancestors
  policy.frame_ancestors :self, "https://partner.example.com"
  policy.frame_ancestors :none
end

# config/initializers/secure_headers.rb
SecureHeaders::Configuration.default do |config|
  config.x_frame_options = SecureHeaders::OPT_OUT # expect-finding: rb.clickjacking-disabled  covers: SecureHeaders
  config.x_frame_options = "DENY"
end
