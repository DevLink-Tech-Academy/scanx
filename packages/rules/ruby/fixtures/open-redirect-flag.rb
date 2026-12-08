# One fixture is one project: an older app that turned the open-redirect
# protection on explicitly.
Rails.application.config.action_controller.raise_on_open_redirects = true

class LinksController < ApplicationController
  def show
    redirect_to params[:url]
    redirect_to params[:url], allow_other_host: true # expect-finding: rb.open-redirect-other-host  covers: allow_other_host: true
  end
end
