# config/initializers/session_store.rb
Rails.application.config.session_store :cookie_store, key: "_shop_session", httponly: false # expect-finding: rb.insecure-cookie  covers: session_store
Rails.application.config.session_store :cookie_store, key: "_shop_session", secure: false # expect-finding: rb.insecure-cookie  covers: session_store
Rails.application.config.session_store :cookie_store, :key => "_shop_session", :httponly => false # expect-finding: rb.insecure-cookie  covers: session_store
Rails.application.config.session_store :cookie_store, key: "_shop_session", same_site: :none # expect-finding: rb.insecure-cookie  covers: session_store

# Hardened session store settings stay silent.
Rails.application.config.session_store :cookie_store, key: "_shop_session", httponly: true, secure: true
Rails.application.config.session_store :cookie_store, key: "_shop_session", same_site: :lax
Rails.application.config.session_store :cookie_store, key: "_shop_session", secure: Rails.env.production?

Rails.application.config.action_dispatch.cookies_same_site_protection = :none # expect-finding: rb.insecure-cookie  covers: cookies_same_site_protection
Rails.application.config.action_dispatch.cookies_same_site_protection = :lax

# Rack session middleware (Sinatra / Rack apps).
use Rack::Session::Cookie, key: "rack.session", secret: ENV.fetch("SESSION_SECRET"), httponly: false # expect-finding: rb.insecure-cookie  covers: Rack::Session::Cookie
use Rack::Session::Cookie, key: "rack.session", secret: ENV.fetch("SESSION_SECRET"), secure: false # expect-finding: rb.insecure-cookie  covers: Rack::Session::Cookie
use Rack::Session::Cookie, key: "rack.session", secret: ENV.fetch("SESSION_SECRET"), httponly: true, secure: true

class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    cookies[:remember_me] = { value: user.remember_token, httponly: false } # expect-finding: rb.insecure-cookie  covers: cookies jar
    cookies.permanent[:pref] = { value: "dark", secure: false } # expect-finding: rb.insecure-cookie  covers: cookies jar
    cookies[:theme] = { value: "dark", :httponly => false } # expect-finding: rb.insecure-cookie  covers: cookies jar
    response.set_cookie("sid", value: user.sid, httponly: false) # expect-finding: rb.insecure-cookie  covers: cookies jar

    # Heuristic: an auth-named cookie written with no options is readable by
    # script (Rails cookies are not HttpOnly by default).
    cookies.permanent[:auth_token] = user.auth_token # expect-finding: rb.insecure-cookie  covers: auth cookie without HttpOnly
    cookies[:session_id] = user.session_id # expect-finding: rb.insecure-cookie  covers: auth cookie without HttpOnly
    cookies["remember_token"] = { value: user.remember_token, expires: 2.weeks.from_now } # expect-finding: rb.insecure-cookie  covers: auth cookie without HttpOnly

    # Safe twins.
    cookies[:remember_me] = { value: user.remember_token, httponly: true, secure: true }
    cookies.permanent[:auth_token] = { value: user.auth_token, httponly: true }
    cookies.signed[:user_id] = user.id
    cookies.encrypted[:auth_token] = { value: user.auth_token, httponly: true }
    cookies[:theme] = "dark"
    cookies[:author] = user.name
    cookies[:considered] = "1"
    cookies[:session_expired] = true
    cookies[:csrf_token] = form_authenticity_token
    cookies["XSRF-TOKEN"] = form_authenticity_token
    cookies[:locale] = { value: params[:locale], expires: 1.year.from_now }
    response.set_cookie("sid", value: user.sid, httponly: true, secure: true)
    token = cookies[:auth_token]
    cookies.delete(:auth_token)
    # Clearing an auth cookie (nil / empty value) is a logout, not a write of a token.
    cookies[:remember_token] = nil
    cookies.permanent[:auth_token] = ""
    cookies[:session_id] = ''
  end
end
