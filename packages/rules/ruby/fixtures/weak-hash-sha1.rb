class ApiToken < ApplicationRecord
  def digest_token
    Digest::SHA1.hexdigest(token) # expect-finding: rb.weak-hash-sha1  covers: Digest::SHA1
    sha = Digest::SHA1.new # expect-finding: rb.weak-hash-sha1  covers: Digest::SHA1
    sha << token
    ::Digest::SHA1.base64digest(token) # expect-finding: rb.weak-hash-sha1  covers: Digest::SHA1
  end

  def signature
    OpenSSL::Digest::SHA1.new # expect-finding: rb.weak-hash-sha1  covers: OpenSSL::Digest::SHA1
    OpenSSL::Digest::SHA1.digest(token) # expect-finding: rb.weak-hash-sha1  covers: OpenSSL::Digest::SHA1
    OpenSSL::Digest.new("SHA1") # expect-finding: rb.weak-hash-sha1  covers: OpenSSL::Digest.new("SHA1")
    OpenSSL::Digest.digest('sha1', token) # expect-finding: rb.weak-hash-sha1  covers: OpenSSL::Digest.new("SHA1")
  end

  # Hardened.
  def safe
    Digest::SHA256.digest(token)
    Digest::SHA384.hexdigest(token)
    OpenSSL::Digest::SHA512.new
    OpenSSL::Digest.new("sha256")
  end
end
