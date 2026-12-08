using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class PlaintextPasswordCompare
    {
        public bool Login(User u, string input)
        {
            return u.Password == input; // expect-finding: cs.plaintext-password-compare covers: string equality
        }

        // Hardened.
        public bool LoginSafe(User u, string input, Func<string, string, bool> verify)
        {
            return verify(input, u.PasswordHash);
        }
    }
    public class User { public string Password; public string PasswordHash; }
}

namespace Fixtures
{
    public class Guard
    {
        public bool NoPassword(User u) { return u.Password == null; }
    }
}
