# config/application.rb / config/environments/staging.rb
Rails.application.configure do
  config.hosts.clear # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.hosts << /.*/ # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.hosts << /\A.+\z/ # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.hosts = nil # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.hosts << IPAddr.new("0.0.0.0/0") # expect-finding: rb.permissive-hosts  covers: config.hosts
  config.host_authorization = { exclude: ->(request) { true } } # expect-finding: rb.permissive-hosts  covers: host_authorization
  config.host_authorization = { exclude: lambda { |_r| true } } # expect-finding: rb.permissive-hosts  covers: host_authorization

  # Safe twins: named hosts, a subdomain pattern, a health-check exclusion.
  config.hosts << "example.com"
  config.hosts << ".example.com"
  config.hosts << /.*\.example\.com/
  config.hosts += ["api.example.com", "www.example.com"]
  config.hosts = ["example.com"]
  config.host_authorization = { exclude: ->(request) { request.path == "/up" } }
  config.hosts.include?("example.com")
end
