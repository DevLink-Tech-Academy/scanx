# One fixture is one project: this one is a Rails >= 7.0 app, whose
# redirect_to raises on another host (raise_on_open_redirects) unless the call
# passes allow_other_host: true.
module Shop
  class Application < Rails::Application
    config.load_defaults 7.1
  end
end

class SessionsController < ApplicationController
  def create
    redirect_to params[:return_to]
    redirect_back_or_to params[:return_to]
    redirect_to params[:u], allow_other_host: true # expect-finding: rb.open-redirect-other-host  covers: allow_other_host: true
    redirect_back(fallback_location: params[:fallback], allow_other_host: true) # expect-finding: rb.open-redirect-other-host  covers: allow_other_host: true
  end
end
