# config/environments/staging.rb (any environment but development / test).
Rails.application.configure do
  config.consider_all_requests_local = true # expect-finding: rb.debug-enabled  covers: consider_all_requests_local
  config.consider_all_requests_local = false
  config.middleware.use BetterErrors::Middleware # expect-finding: rb.debug-enabled  covers: better_errors / web-console
  config.web_console.allowed_ips = "0.0.0.0/0" # expect-finding: rb.debug-enabled  covers: better_errors / web-console
  config.web_console.whitelisted_ips = %w[10.0.0.0/8 0.0.0.0/0] # expect-finding: rb.debug-enabled  covers: better_errors / web-console
  config.web_console.allowed_ips = "10.0.0.0/8"
end

# Gemfile: debugging consoles shipped to every environment.
source "https://rubygems.org"
gem "rails", "~> 7.1"
gem "better_errors" # expect-finding: rb.debug-enabled  covers: better_errors / web-console
gem "web-console", ">= 4.1" # expect-finding: rb.debug-enabled  covers: better_errors / web-console
gem "binding_of_caller", require: false # expect-finding: rb.debug-enabled  covers: better_errors / web-console

group :development do
  gem "better_errors"
  gem "web-console"
end

group :development, :test do
  gem "rspec-rails"
  gem "binding_of_caller"
end

gem "web-console", group: :development
gem "better_errors", groups: [:development]

# Sinatra: exception pages with backtraces outside development.
class App < Sinatra::Base
  set :show_exceptions, true # expect-finding: rb.debug-enabled  covers: Sinatra show_exceptions
  enable :show_exceptions # expect-finding: rb.debug-enabled  covers: Sinatra show_exceptions
  set :show_exceptions, false
  disable :show_exceptions
  enable :sessions

  configure :development do
    set :show_exceptions, true
    enable :show_exceptions
  end

  configure :development, :test do
    set :show_exceptions, true
  end
end
