class PasswordResetsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    token = rand(36**16).to_s(36) # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
    user.reset_token = Random.rand(1_000_000).to_s # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
    @otp_code = Random.new.rand(100_000..999_999) # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
    api_key = Kernel.rand(2**64).to_s(16) # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
    temp_password = ("a".."z").to_a.sample(10).join # expect-finding: rb.insecure-random  covers: Array#sample / shuffle
    session_id = CHARS.shuffle.first(32).join # expect-finding: rb.insecure-random  covers: Array#sample / shuffle
    token = (1..8).map { rand(9) }.join # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
    self.token_expires_at = Time.now + rand(3600)
    @password_reset_delay = rand(30)
    otp_ttl = rand(60..120)
    user.save
  end

  def generate_token
    rand(10**12).to_s # expect-finding: rb.insecure-random  covers: Kernel#rand / Random
  end

  # Not security-sensitive, or cryptographically random.
  def safe
    token = SecureRandom.hex(32)
    user.reset_token = SecureRandom.urlsafe_base64
    otp = SecureRandom.random_number(1_000_000)
    delay = rand(5)
    @featured = Product.all.sample(3)
    colors = PALETTE.shuffle
    jitter = Random.rand(0.5)
  end

  def shuffle_playlist
    tracks.shuffle
    rand(100)
  end
end
