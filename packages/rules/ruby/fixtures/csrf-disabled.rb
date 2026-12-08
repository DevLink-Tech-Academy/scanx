class PaymentsController < ApplicationController
  skip_before_action :verify_authenticity_token # expect-finding: rb.csrf-disabled  covers: skip_before_action :verify_authenticity_token
  skip_before_action :verify_authenticity_token, only: [:create] # expect-finding: rb.csrf-disabled  covers: skip_before_action :verify_authenticity_token
  skip_before_filter :verify_authenticity_token # expect-finding: rb.csrf-disabled  covers: skip_before_action :verify_authenticity_token
  skip_forgery_protection # expect-finding: rb.csrf-disabled  covers: skip_forgery_protection
  skip_forgery_protection only: :webhook # expect-finding: rb.csrf-disabled  covers: skip_forgery_protection
  protect_from_forgery with: :null_session # expect-finding: rb.csrf-disabled  covers: protect_from_forgery with: :null_session

  # Unrelated callbacks stay silent.
  skip_before_action :authenticate_user!
  before_action :verify_authenticity_token
end

class SafeController < ApplicationController
  protect_from_forgery with: :exception
  protect_from_forgery prepend: true
end

# An API namespace answers token-authenticated clients: null_session is the
# documented setting there.
module Api
  class BaseController < ApplicationController
    protect_from_forgery with: :null_session
  end
end

module API
  module V1
    class OrdersController < ApplicationController
      protect_from_forgery with: :null_session
    end
  end
end

Rails.application.configure do
  config.action_controller.allow_forgery_protection = false # expect-finding: rb.csrf-disabled  covers: forgery protection config off
  config.action_controller.allow_forgery_protection = true
  config.action_controller.default_protect_from_forgery = false # expect-finding: rb.csrf-disabled  covers: forgery protection config off
  config.action_controller.default_protect_from_forgery = true
end

class WebhooksController < ApplicationController
  protect_from_forgery except: [:stripe, :github] # expect-finding: rb.csrf-disabled  covers: protect_from_forgery except:
  protect_from_forgery with: :exception, except: :callback # expect-finding: rb.csrf-disabled  covers: protect_from_forgery except:
  protect_from_forgery with: :exception, only: [:create]
end
