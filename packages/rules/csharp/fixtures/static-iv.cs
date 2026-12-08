using System;
using System.Security.Cryptography;
using System.Text;

namespace Fixtures
{
    public class StaticIv
    {
        public void Literal(Aes aes)
        {
            aes.IV = Encoding.UTF8.GetBytes("0000000000000000"); // expect-finding: cs.static-iv covers: System.Security.Cryptography
        }

        // Hardened: GenerateIV.
        public void Random(Aes aes)
        {
            aes.GenerateIV();
        }

        public object Bouncy(KeyParameter key)
        {
            var a = new ParametersWithIV(key, new byte[16]); // expect-finding: cs.static-iv covers: BouncyCastle
            return new ParametersWithIV(key, Encoding.ASCII.GetBytes("abcdefghijklmnop")); // expect-finding: cs.static-iv covers: BouncyCastle
        }

        // Hardened: random nonce per message.
        public object BouncySafe(KeyParameter key)
        {
            var iv = RandomNumberGenerator.GetBytes(16);
            return new ParametersWithIV(key, iv);
        }
    }
}
