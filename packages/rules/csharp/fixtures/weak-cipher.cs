using System;
using System.Security.Cryptography;
using System.Text;

namespace Fixtures
{
    public class WeakCipher
    {
        public void Des()
        {
            DES.Create(); // expect-finding: cs.weak-cipher covers: System.Security.Cryptography
        }

        public void Ecb(Aes aes)
        {
            aes.Mode = CipherMode.ECB; // expect-finding: cs.weak-cipher covers: System.Security.Cryptography
        }

        public void Legacy()
        {
            new TripleDESCryptoServiceProvider(); // expect-finding: cs.weak-cipher covers: CryptoServiceProvider classes
        }

        // Hardened: AES-GCM.
        public void Gcm(byte[] key)
        {
            new AesGcm(key);
        }

        public void Bouncy()
        {
            var e1 = new DesEngine(); // expect-finding: cs.weak-cipher covers: BouncyCastle
            var e2 = new DesEdeEngine(); // expect-finding: cs.weak-cipher covers: BouncyCastle
            var e3 = new Org.BouncyCastle.Crypto.Engines.RC2Engine(); // expect-finding: cs.weak-cipher covers: BouncyCastle
            var c1 = CipherUtilities.GetCipher("AES/ECB/PKCS7Padding"); // expect-finding: cs.weak-cipher covers: BouncyCastle
            var c2 = CipherUtilities.GetCipher("DESede/CBC/PKCS7Padding"); // expect-finding: cs.weak-cipher covers: BouncyCastle
        }

        // Hardened: AES engine / GCM transformation.
        public void BouncySafe(string name)
        {
            var e = new AesEngine();
            var c = CipherUtilities.GetCipher("AES/GCM/NoPadding");
            var d = CipherUtilities.GetCipher(name);
        }
    }
}
