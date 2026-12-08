module Encryption
  IV = "0123456789abcdef" # expect-finding: rb.static-iv  covers: IV constant
  DEFAULT_IV = 'fedcba9876543210' # expect-finding: rb.static-iv  covers: IV constant
  NONCE = "abcdefabcdef" # expect-finding: rb.static-iv  covers: IV constant

  def self.encrypt(data, key)
    cipher = OpenSSL::Cipher.new("aes-256-cbc")
    cipher.encrypt
    cipher.key = key
    cipher.iv = "1234567890123456" # expect-finding: rb.static-iv  covers: cipher.iv = literal
    cipher.iv = "\x00" * 16 # expect-finding: rb.static-iv  covers: cipher.iv = literal
    iv = "aaaaaaaaaaaaaaaa" # expect-finding: rb.static-iv  covers: IV constant
    cipher.iv = iv
    cipher.update(data) + cipher.final
  end

  # Hardened: a fresh random IV per message.
  def self.encrypt_safe(data, key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.iv = cipher.random_iv
    iv = SecureRandom.random_bytes(12)
    cipher.iv = iv
    cipher.iv_len = 12
    @iv = cipher.random_iv
  end

  VALID_IV = SecureRandom.random_bytes(16)
end
