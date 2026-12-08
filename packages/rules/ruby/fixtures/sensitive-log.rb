class SessionsController < ApplicationController
  def create
    Rails.logger.info("login attempt #{params[:email]} / #{params[:password]}") # expect-finding: rb.sensitive-log  covers: Rails.logger
    Rails.logger.debug "token=#{params[:user][:auth_token]}" # expect-finding: rb.sensitive-log  covers: Rails.logger
    logger.warn("reset with #{params.fetch(:new_password)}") # expect-finding: rb.sensitive-log  covers: logger
    @logger.error("api key #{params["api_key"]}") # expect-finding: rb.sensitive-log  covers: logger
    user = User.find_by(email: params[:email])
    logger.info("created #{user.email} with #{user.password}") # expect-finding: rb.sensitive-log  covers: logger
    puts "secret: #{params[:secret]}" # expect-finding: rb.sensitive-log  covers: puts
    logger.info("pin #{params[:pin]}") # expect-finding: rb.sensitive-log  covers: logger
    logger.info("pd #{params[:passphrase]}") # expect-finding: rb.sensitive-log  covers: logger
    logger.info("key #{params[:secret_key]}") # expect-finding: rb.sensitive-log  covers: logger
    $stdout.puts params[:password] # expect-finding: rb.sensitive-log  covers: puts
    STDERR.puts params[:password] # expect-finding: rb.sensitive-log  covers: puts
    warn params[:password] # expect-finding: rb.sensitive-log  covers: puts
  end

  # Hardened: identifiers only, a fixed message, filtered params.
  def safe
    Rails.logger.info("user #{@user.id}")
    Rails.logger.info("login attempt for #{params[:email]}")
    logger.info("password reset requested")
    logger.info("password changed for #{current_user.email}")
    Rails.logger.info(request.filtered_parameters.inspect)
    puts "starting import"
    Rails.logger.info("token length #{params[:token].to_s.length > 0}")
  end
end
