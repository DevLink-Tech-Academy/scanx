class User < ApplicationRecord
  def hash_password
    self.password = Digest::MD5.hexdigest(password) # expect-finding: rb.weak-hash-md5  covers: Digest::MD5
    Digest::MD5.digest(salt + password) # expect-finding: rb.weak-hash-md5  covers: Digest::MD5
    md5 = ::Digest::MD5.new # expect-finding: rb.weak-hash-md5  covers: Digest::MD5
    md5.update(password)
    Digest::MD5.file(path).base64digest # expect-finding: rb.weak-hash-md5  covers: Digest::MD5
  end

  def fingerprint
    OpenSSL::Digest::MD5.hexdigest(email) # expect-finding: rb.weak-hash-md5  covers: OpenSSL::Digest::MD5
    OpenSSL::Digest::MD5.new # expect-finding: rb.weak-hash-md5  covers: OpenSSL::Digest::MD5
    OpenSSL::Digest.new("MD5") # expect-finding: rb.weak-hash-md5  covers: OpenSSL::Digest.new("MD5")
    OpenSSL::Digest.new('md5').hexdigest(email) # expect-finding: rb.weak-hash-md5  covers: OpenSSL::Digest.new("MD5")
    OpenSSL::Digest.hexdigest("MD5", email) # expect-finding: rb.weak-hash-md5  covers: OpenSSL::Digest.new("MD5")
  end

  # Hardened: SHA-256 and stronger.
  def safe
    Digest::SHA256.hexdigest(password)
    OpenSSL::Digest::SHA256.new
    OpenSSL::Digest.new("SHA256")
    OpenSSL::Digest.hexdigest("SHA512", email)
    Digest::SHA2.new(512).hexdigest(email)
  end
end
