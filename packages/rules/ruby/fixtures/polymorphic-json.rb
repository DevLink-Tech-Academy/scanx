require "json"
require "oj"

class ApiController < ApplicationController
  # JSON.load honours json_class class hints (create_additions).
  def json_load
    JSON.load(request.raw_post) # expect-finding: rb.polymorphic-json  covers: JSON.load
    JSON.restore(params[:doc]) # expect-finding: rb.polymorphic-json  covers: JSON.load
  end

  def json_parse_additions
    JSON.parse(params[:doc], create_additions: true) # expect-finding: rb.polymorphic-json  covers: JSON.parse create_additions: true
    JSON.parse(request.body.read, symbolize_names: true, create_additions: true) # expect-finding: rb.polymorphic-json  covers: JSON.parse create_additions: true
  end

  def oj_object_mode
    Oj.load(params[:doc], mode: :object) # expect-finding: rb.polymorphic-json  covers: Oj object mode
  end

  # Hardened: plain parse, additions off, other Oj modes, fixed data.
  def safe
    JSON.parse(params[:doc])
    JSON.parse(params[:doc], symbolize_names: true)
    JSON.parse(params[:doc], create_additions: false)
    Oj.load(params[:doc], mode: :strict)
    JSON.load(File.read("config/defaults.json"))
    render json: @user
  end
end
