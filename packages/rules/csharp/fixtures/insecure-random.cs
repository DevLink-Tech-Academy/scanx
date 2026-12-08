using System;
using System.Security.Cryptography;
using System.Text;

namespace Fixtures
{
    public class InsecureRandom
    {
        public string GenerateResetToken()
        {
            return new Random().Next().ToString(); // expect-finding: cs.insecure-random covers: System.Random
        }

        // Hardened: RandomNumberGenerator for secrets; Random elsewhere.
        public int RollDice()
        {
            return new Random().Next(6);
        }
    }
}
