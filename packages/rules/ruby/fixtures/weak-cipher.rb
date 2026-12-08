module Encryption
  def self.legacy(data, key)
    cipher = OpenSSL::Cipher.new("des-cbc") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher.new("DES-EDE3-CBC") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher.new("rc4") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher.new("bf-cbc") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher.new("aes-128-ecb") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher::Cipher.new("des3") # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher.new
    OpenSSL::Cipher::DES.new # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher::DES / RC4 / BF
    OpenSSL::Cipher::RC4.new # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher::DES / RC4 / BF
    OpenSSL::Cipher::BF.new(:CBC) # expect-finding: rb.weak-cipher  covers: OpenSSL::Cipher::DES / RC4 / BF
    OpenSSL::Cipher::AES.new(128, :ECB) # expect-finding: rb.weak-cipher  covers: AES ECB mode
    OpenSSL::Cipher::AES256.new(:ECB) # expect-finding: rb.weak-cipher  covers: AES ECB mode
    cipher.encrypt
  end

  # Hardened: AES-GCM / CBC with a strong cipher.
  def self.modern(data, key)
    OpenSSL::Cipher.new("aes-256-gcm")
    OpenSSL::Cipher.new("AES-256-CBC")
    OpenSSL::Cipher.new("chacha20-poly1305")
    OpenSSL::Cipher::AES.new(256, :GCM)
    OpenSSL::Cipher::AES256.new(:CBC)
    OpenSSL::Cipher.new(Rails.configuration.cipher_name)
  end
end
