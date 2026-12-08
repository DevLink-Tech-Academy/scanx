class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception

  private

  # Seeded: a client-controlled cookie is unmarshalled (rb.deserialization).
  def load_preferences
    Marshal.load(Base64.decode64(cookies[:prefs])) # seeded: rb.deserialization
  end

  # Safe twin: the same cookie parsed as data-only JSON.
  def load_preferences_safely
    JSON.parse(Base64.decode64(cookies[:prefs]))
  end
end
