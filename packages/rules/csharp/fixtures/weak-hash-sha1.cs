using System.Security.Cryptography;

namespace Fixtures
{
    class WeakHashSha1
    {
        void Vulnerable()
        {
            var sha1 = SHA1.Create(); // expect-finding: cs.weak-hash-sha1 covers: System.Security.Cryptography
        }

        void Safe()
        {
            var sha256 = SHA256.Create();
        }

        void Legacy(byte[] data)
        {
            var m = new SHA1Managed(); // expect-finding: cs.weak-hash-sha1 covers: SHA1CryptoServiceProvider
            var p = new SHA1CryptoServiceProvider(); // expect-finding: cs.weak-hash-sha1 covers: SHA1CryptoServiceProvider
            var d = SHA1.HashData(data); // expect-finding: cs.weak-hash-sha1 covers: SHA1CryptoServiceProvider
        }

        void LegacySafe(byte[] data)
        {
            var m = new SHA256Managed();
            var d = SHA256.HashData(data);
        }

        void Bouncy()
        {
            var digest = new Sha1Digest(); // expect-finding: cs.weak-hash-sha1 covers: BouncyCastle
        }

        void BouncySafe()
        {
            var digest = new Sha256Digest();
        }
    }
}
