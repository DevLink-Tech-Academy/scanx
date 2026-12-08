using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class JwtUnverified
    {
        public object Params()
        {
            return new TokenValidationParameters { ValidateIssuer = true, ValidateLifetime = false }; // expect-finding: cs.jwt-unverified covers: TokenValidationParameters
        }

        public void Mutate(TokenValidationParameters p)
        {
            p.RequireSignedTokens = false; // expect-finding: cs.jwt-unverified covers: TokenValidationParameters
        }

        // Hardened.
        public object Safe()
        {
            return new TokenValidationParameters { ValidateIssuerSigningKey = true, ValidateLifetime = true };
        }

        public string ReadOnly(string t)
        {
            var handler = new JwtSecurityTokenHandler();
            var jwt = handler.ReadJwtToken(t); // expect-finding: cs.jwt-unverified covers: JwtSecurityTokenHandler
            return jwt.Claims.First(c => c.Type == "sub").Value;
        }

        public object ReadInline(string t)
        {
            return new JwtSecurityTokenHandler().ReadToken(t); // expect-finding: cs.jwt-unverified covers: JwtSecurityTokenHandler
        }

        // Hardened: the same function validates the token.
        public string ReadValidated(string t, TokenValidationParameters p)
        {
            var handler = new JwtSecurityTokenHandler();
            handler.ValidateToken(t, p, out var validated);
            var jwt = handler.ReadJwtToken(t);
            return jwt.Subject;
        }

        // Safe: the token comes from the authentication handler (already validated).
        public async Task<string> ReadFromAuthHandler()
        {
            var raw = await HttpContext.GetTokenAsync("access_token");
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw);
            return jwt.Subject;
        }

        // Not JWT: a JSON reader's ReadToken.
        public void JsonRead(JsonReader reader)
        {
            reader.ReadToken();
        }

        public string JwtNet(string token, string secret, IJwtDecoder decoder)
        {
            var json = JwtBuilder.Create().WithAlgorithm(new HMACSHA256Algorithm()).DoNotVerifySignature().Decode(token); // expect-finding: cs.jwt-unverified covers: JWT.Net
            return decoder.Decode(token, secret, verify: false); // expect-finding: cs.jwt-unverified covers: JWT.Net
        }

        // Hardened: JWT.Net verifying the signature; a Base64 decode.
        public string JwtNetSafe(string token, string secret, IJwtDecoder decoder)
        {
            var json = JwtBuilder.Create().WithAlgorithm(new HMACSHA256Algorithm()).WithSecret(secret).MustVerifySignature().Decode(token);
            var raw = Base64UrlEncoder.Decode(token);
            return decoder.Decode(token, secret, verify: true);
        }
    }
}
