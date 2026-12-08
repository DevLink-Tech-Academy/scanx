class AdminController < ApplicationController
  http_basic_authenticate_with name: "admin", password: "Adm1n!2024" # expect-finding: rb.hardcoded-credential  covers: http_basic_authenticate_with
  http_basic_authenticate_with name: ENV["ADMIN_USER"], password: ENV["ADMIN_PASSWORD"]
end

ActiveRecord::Base.establish_connection(adapter: "postgresql", username: "app", password: "pg_Pass-9931") # expect-finding: rb.hardcoded-credential  covers: credential pairs (SMTP / database)
ActiveRecord::Base.establish_connection(adapter: "postgresql", password: ENV.fetch("DB_PASSWORD"))

Rails.application.configure do
  config.action_mailer.smtp_settings = {
    address: "smtp.example.com",
    user_name: "mailer",
    password: "SmtpP@ss123", # expect-finding: rb.hardcoded-credential  covers: credential pairs (SMTP / database)
  }
  config.action_mailer.smtp_settings = {
    address: "smtp.example.com",
    password: Rails.application.credentials.dig(:smtp, :password),
  }
end

Net::SMTP.start("smtp.example.com", 587, "example.com", "mailer", "Sm7p!secret", :plain) do |smtp| # expect-finding: rb.hardcoded-credential  covers: credential pairs (SMTP / database)
  smtp.send_message(msg, from, to)
end

module Credentials
  ADMIN_PASSWORD = "Sup3rS3cret!" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
  ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
  GITHUB_TOKEN = "ghp_1234567890abcdefABCDEF" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
  API_KEY = "sk_live_51Hx9a2b3c4d" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable

  def self.configure
    Stripe.api_key = "sk_test_7Hq2-Lw9Zb-Tc41x-Pd80m" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
    db_password = "r00t#pass" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
    @client_secret = "cl1ent-s3cret-v@lue" # expect-finding: rb.hardcoded-credential  covers: secret-named constant or variable
  end

  # Not hard-coded: environment, credentials, request data, placeholders, labels.
  def self.safe
    password = params[:password]
    admin_password = ENV.fetch("ADMIN_PASSWORD")
    Stripe.api_key = Rails.application.credentials.stripe[:secret_key]
    db_password = "changeme"
    api_token = "<%= ENV['API_TOKEN'] %>"
    smtp_password = ""
    reset_token = SecureRandom.urlsafe_base64
    secret = "${APP_SECRET}"
    password_label = "Password"
    password_format = "(?=.*\\d)(?=.*[a-z])"
    token_header = "X-Auth-Token"
    reset_token_param = "reset_password_token"
    password_confirmation_field = "user[password_confirmation]"
    secret_path = "/etc/app/secret.txt"
    session_token = "your_token_here"
    masked_password = "********"
  end

  # A hard-coded fallback behind an environment lookup.
  APP_SECRET = ENV.fetch("APP_SECRET") { "fallb4ck-s3cret!" } # expect-finding: rb.hardcoded-credential  covers: hard-coded fallback credential
  ADMIN_PASSWORD_DEV = ENV["ADMIN_PASSWORD"] || "Adm1n#dev" # expect-finding: rb.hardcoded-credential  covers: hard-coded fallback credential
  Stripe.api_key = ENV.fetch("STRIPE_API_KEY", "sk_test_fallback_123") # expect-finding: rb.hardcoded-credential  covers: hard-coded fallback credential
  SMTP_PASSWORD = ENV.fetch("SMTP_PASSWORD", "changeme")
  DB_PASSWORD = ENV["DB_PASSWORD"] || ""
  API_TOKEN = ENV.fetch("API_TOKEN") { raise "API_TOKEN missing" }

  PASSWORD_MIN_LENGTH = 8
  PASSWORD_REGEX = "(?=.*\\d)(?=.*[a-z])"
  TOKEN_HEADER = "X-Auth-Token"
end
