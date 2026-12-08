import io.jsonwebtoken.Jwts

class JwtUnverified {
    fun parseAny(token: String, key: ByteArray): Any = Jwts.parser().setSigningKey(key).parse(token) // expect-finding: kt.jwt-unverified covers: jjwt

    // Hardened.
    fun parseSigned(token: String, key: ByteArray): Any = Jwts.parser().setSigningKey(key).parseClaimsJws(token)
}

// Depth phase 4: auth0 java-jwt decode without verify.
class Auth0Unverified {
    fun userOf(token: String): String {
        val jwt = JWT.decode(token) // expect-finding: kt.jwt-unverified covers: auth0 java-jwt
        return jwt.subject
    }

    // Hardened: verified with a pinned algorithm.
    fun userOfVerified(token: String, secret: String): String {
        val jwt = JWT.require(Algorithm.HMAC256(secret)).build().verify(token)
        return jwt.subject
    }

    // Hardened: verified first, then decoded for header inspection.
    fun headerOf(token: String, verifier: JWTVerifier): String {
        verifier.verify(token)
        return JWT.decode(token).keyId
    }

    // A non-JWT decode.
    fun bytesOf(s: String): ByteArray = Base64.getDecoder().decode(s)
}
