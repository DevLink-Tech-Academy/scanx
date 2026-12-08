require "base64"
require "oj"

class SessionsController < ApplicationController
  # Marshal: any class the process has loaded can be instantiated.
  def marshal
    Marshal.load(Base64.decode64(params[:state])) # expect-finding: rb.deserialization  covers: Marshal.load / restore
    blob = cookies[:cart]
    Marshal.restore(blob) # expect-finding: rb.deserialization  covers: Marshal.load / restore
    Marshal.load(request.body.read) # expect-finding: rb.deserialization  covers: Marshal.load / restore
  end

  # Oj's default mode is :object (it honours "^o" class hints).
  def oj
    Oj.load(request.raw_post) # expect-finding: rb.deserialization  covers: Oj.load (object mode)
    Oj.object_load(params[:doc]) # expect-finding: rb.deserialization  covers: Oj.load (object mode)
  end

  # YAML.unsafe_load / Psych.unsafe_load build arbitrary objects on every Psych
  # (the non-literal call is also rb.yaml-unsafe-load).
  def yaml
    YAML.unsafe_load(params[:config]) # expect-finding: rb.deserialization  expect-finding: rb.yaml-unsafe-load  covers: YAML.unsafe_load / Psych.unsafe_load
    Psych.unsafe_load(request.body.read) # expect-finding: rb.deserialization  expect-finding: rb.yaml-unsafe-load  covers: YAML.unsafe_load / Psych.unsafe_load
  end

  # Hardened: data-only formats, strict Oj modes, server-side data.
  def safe
    Marshal.load(File.binread(Rails.root.join("tmp", "cache.bin")))
    Marshal.load(Rails.cache.read("state"))
    JSON.parse(params[:doc])
    Oj.load(params[:doc], mode: :strict)
    Oj.load(params[:doc], mode: :compat)
    Oj.safe_load(params[:doc])
    YAML.safe_load(params[:config])
    Marshal.dump(params[:state])
  end
end
