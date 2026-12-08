class AdminController < ApplicationController
  # Seeded: a request parameter picks the redirect target (rb.open-redirect).
  def login
    redirect_to params[:next] # seeded: rb.open-redirect
  end

  # Safe twin: url_from keeps the redirect on this host.
  def login_safely
    redirect_to url_from(params[:next]) || admin_root_path
  end
end
