class ApiController < ApplicationController
  def current_claims
    token = request.headers["Authorization"].to_s.split(" ").last
    JWT.decode(token, nil, false) # expect-finding: rb.jwt-unverified  covers: JWT.decode verify false
    JWT.decode(token, secret, false) # expect-finding: rb.jwt-unverified  covers: JWT.decode verify false
    JWT.decode(token, nil, true, algorithm: "none") # expect-finding: rb.jwt-unverified  covers: algorithm none
    JWT.decode(token, key, true, { algorithms: ["none"] }) # expect-finding: rb.jwt-unverified  covers: algorithm none
    JWT.encode(payload, nil, "none") # expect-finding: rb.jwt-unverified  covers: algorithm none
    JWT.decode(token, key, true, { algorithm: "HS256", verify_expiration: false }) # expect-finding: rb.jwt-unverified  covers: verify_expiration: false
  end

  # Hardened: a pinned algorithm with verification on.
  def safe
    JWT.decode(token, Rails.application.secret_key_base, true, algorithm: "HS256")
    JWT.decode(token, key, true, { algorithms: ["RS256"] })
    JWT.decode(token, key)
    JWT.encode(payload, key, "HS256")
    JWT.decode(token, key, true, { verify_expiration: true, algorithm: "HS256" })
    # A nil key with a JWKS loader or a key-finder block still verifies (Auth0 / Cognito).
    JWT.decode(token, nil, true, { algorithms: ["RS256"], jwks: jwks_loader })
    JWT.decode(token, nil, true, algorithm: "RS256") { |header| find_key(header["kid"]) }
  end
end
