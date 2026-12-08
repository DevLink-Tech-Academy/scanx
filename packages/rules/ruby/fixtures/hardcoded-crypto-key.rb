Railsgoat::Application.config.secret_key_base = "2f1d90a26236c3245d96f5606c201a780dc9ca687e5ed82b45e211bb5dc84c18" # expect-finding: rb.hardcoded-crypto-key  covers: secret_key_base / secret_token
Rails.application.config.secret_token = "9f8e7d6c5b4a39281706f5e4d3c2b1a0" # expect-finding: rb.hardcoded-crypto-key  covers: secret_key_base / secret_token

module Encryption
  KEY = "123456789101112123456789101112ab" # expect-finding: rb.hardcoded-crypto-key  covers: KEY constant
  ENCRYPTION_KEY = 'w3Ak!Zq9-key-material' # expect-finding: rb.hardcoded-crypto-key  covers: KEY constant
  SIGNING_KEY = "s1gn1ng" # expect-finding: rb.hardcoded-crypto-key  covers: KEY constant

  def self.encrypt(data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = "0123456789abcdef0123456789abcdef" # expect-finding: rb.hardcoded-crypto-key  covers: cipher.key = literal
    cipher.update(data) + cipher.final
  end

  def self.sign(payload, data)
    JWT.encode(payload, "my$ecretK3y", "HS256") # expect-finding: rb.hardcoded-crypto-key  covers: JWT / HMAC / MessageEncryptor key
    OpenSSL::HMAC.hexdigest("SHA256", "hmac-k3y-123", data) # expect-finding: rb.hardcoded-crypto-key  covers: JWT / HMAC / MessageEncryptor key
    ActiveSupport::MessageEncryptor.new("a" * 32) # expect-finding: rb.hardcoded-crypto-key  covers: JWT / HMAC / MessageEncryptor key
    ActiveSupport::MessageVerifier.new("v3rifier-secret") # expect-finding: rb.hardcoded-crypto-key  covers: JWT / HMAC / MessageEncryptor key
  end

  # Hardened: keys from the environment / credentials, ids that are not keys.
  def self.safe(payload, data)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.key = ENV.fetch("ENCRYPTION_KEY")
    cipher.key = Rails.application.credentials.encryption_key
    cipher.key = cipher.random_key
    JWT.encode(payload, Rails.application.secret_key_base, "HS256")
    OpenSSL::HMAC.hexdigest("SHA256", ENV["HMAC_KEY"], data)
    ActiveSupport::MessageEncryptor.new(Rails.application.key_generator.generate_key("salt", 32))
  end
end

Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE")
Rails.application.config.secret_key_base = ENV["SECRET_KEY_BASE"]
Rails.application.config.secret_key_base = "<%= ENV['SECRET_KEY_BASE'] %>"
STRIPE_KEY_ID = "kid_12345678"
CACHE_KEY = "users/index"
API_KEY_HEADER = "X-Api-Key"
RSA_KEY = File.read(Rails.root.join("config", "rsa.pem"))
MASTER_KEY = ""
DEFAULT_KEY = "changeme"
APP_ENCRYPTION_KEY = "Zx9!kq2Lr7vB3nM8" # expect-finding: rb.hardcoded-crypto-key  covers: KEY constant
SECRET_KEY = "f00b4r-b4z-9q8w7e" # expect-finding: rb.hardcoded-crypto-key  covers: KEY constant

# KEY-named constants that are not key material.
PRIMARY_KEY = "id"
SORT_KEY = "created_at"
FOREIGN_KEY = "user_id"
ROUTING_KEY = "orders.created"
TRANSLATION_KEY = "errors.messages.blank"
LOCK_KEY = "import:lock"
S3_KEY = "uploads/avatar.png"
CRYPTO_KEY = "errors.crypto.missing"

# A hard-coded fallback behind an environment lookup is still a hard-coded key.
DATA_ENCRYPTION_KEY = ENV["ENC_KEY"] || "fallback-k3y-0001" # expect-finding: rb.hardcoded-crypto-key  covers: hard-coded fallback key
Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE", "d3v-only-s3cret-base-123") # expect-finding: rb.hardcoded-crypto-key  covers: hard-coded fallback key
JWT_KEY = ENV.fetch("JWT_KEY") { "jwt-fallback-9x8y" } # expect-finding: rb.hardcoded-crypto-key  covers: hard-coded fallback key
SIGNING_KEY = ENV.fetch("SIGNING_KEY", "changeme")
HMAC_KEY = ENV["HMAC_KEY"] || ENV.fetch("LEGACY_HMAC_KEY")
Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE") { "<%= ENV['SKB'] %>" }
