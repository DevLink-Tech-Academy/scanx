class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    if user && user.password == params[:password] # expect-finding: rb.plaintext-password-compare  covers: password ==
      session[:user_id] = user.id
    end
    return if params[:password] != @account.password # expect-finding: rb.plaintext-password-compare  covers: password ==
    admin = Admin.find_by(email: params[:email], password: params[:password]) # expect-finding: rb.plaintext-password-compare  covers: find_by password
    User.where(name: name, password: pass).first # expect-finding: rb.plaintext-password-compare  covers: find_by password
    ActiveSupport::SecurityUtils.secure_compare(user.password, params[:password]) # expect-finding: rb.plaintext-password-compare  covers: secure_compare
  end

  # Hardened: a password hash and its verifier; confirmation checks; hashed lookups.
  def safe
    user = User.find_by(email: params[:email])
    user&.authenticate(params[:password])
    BCrypt::Password.new(user.password_digest) == params[:password]
    params[:password] == params[:password_confirmation]
    user.password == user.password_confirmation
    user.password == nil
    user.password == ""
    user.password_digest == digest
    User.find_by(email: params[:email], password: Digest::SHA256.hexdigest(params[:password]))
  end
end
