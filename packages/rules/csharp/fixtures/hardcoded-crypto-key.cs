using System;
using System.Security.Cryptography;
using System.Text;

namespace Fixtures
{
    public class HardcodedCryptoKey
    {
        public void Literal(Aes aes)
        {
            aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef"); // expect-finding: cs.hardcoded-crypto-key covers: SymmetricAlgorithm.Key
        }

        public void Mac()
        {
            new HMACSHA256(Encoding.UTF8.GetBytes("hmac-secret")); // expect-finding: cs.hardcoded-crypto-key covers: HMAC
        }

        // Hardened: key from configuration.
        public void FromConfig(Aes aes, byte[] key)
        {
            aes.Key = key;
        }

        public object JwtKey()
        {
            return new SymmetricSecurityKey(Encoding.UTF8.GetBytes("my-super-secret-jwt-signing-key-123")); // expect-finding: cs.hardcoded-crypto-key covers: SymmetricSecurityKey
        }

        // Hardened: signing key from configuration.
        public object JwtKeySafe(IConfiguration configuration)
        {
            var a = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(configuration["Jwt:Key"]));
            return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(""));
        }
    }
}
