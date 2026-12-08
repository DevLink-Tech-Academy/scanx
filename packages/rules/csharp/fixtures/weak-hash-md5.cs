using System.Security.Cryptography;

namespace Fixtures
{
    class WeakHashMd5
    {
        void Vulnerable()
        {
            var md5 = MD5.Create(); // expect-finding: cs.weak-hash-md5 covers: System.Security.Cryptography
        }

        void Safe()
        {
            var sha256 = SHA256.Create();
        }

        void Legacy(byte[] data)
        {
            var p = new MD5CryptoServiceProvider(); // expect-finding: cs.weak-hash-md5 covers: MD5CryptoServiceProvider
            var d = MD5.HashData(data); // expect-finding: cs.weak-hash-md5 covers: MD5CryptoServiceProvider
            var h = HashAlgorithm.Create("MD5"); // expect-finding: cs.weak-hash-md5 covers: MD5CryptoServiceProvider
        }

        void LegacySafe(byte[] data)
        {
            var d = SHA256.HashData(data);
            var h = HashAlgorithm.Create("SHA256");
            var p = new SHA256CryptoServiceProvider();
        }

        void Bouncy()
        {
            var digest = new Org.BouncyCastle.Crypto.Digests.MD5Digest(); // expect-finding: cs.weak-hash-md5 covers: BouncyCastle
            var d2 = new MD5Digest(); // expect-finding: cs.weak-hash-md5 covers: BouncyCastle
        }

        void BouncySafe()
        {
            var digest = new Sha256Digest();
        }
    }
}
