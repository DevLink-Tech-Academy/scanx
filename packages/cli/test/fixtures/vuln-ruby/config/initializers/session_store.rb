# Seeded: the session cookie is readable from script (rb.insecure-cookie).
Rails.application.config.session_store :cookie_store, key: "_vuln_ruby_session", httponly: false # seeded: rb.insecure-cookie

# Safe twin: SameSite=Lax cookies (the rule reports only :none).
Rails.application.config.action_dispatch.cookies_same_site_protection = :lax
