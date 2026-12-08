# One fixture is one project: Rails 6.1 defaults, no protection.
module Legacy
  class Application < Rails::Application
    config.load_defaults 6.1
  end
end

class LinksController < ApplicationController
  def show
    redirect_to params[:url] # expect-finding: rb.open-redirect  covers: redirect_to
  end
end
