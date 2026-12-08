using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class Redos
    {
        private static readonly Regex Email = new Regex("^([a-zA-Z0-9]+)*@example\\.com$"); // expect-finding: cs.redos covers: System.Text.RegularExpressions

        public bool Words(string s)
        {
            return Regex.IsMatch(s, @"(\w+\s?)+$"); // expect-finding: cs.redos covers: System.Text.RegularExpressions
        }

        // Hardened.
        private static readonly Regex Safe = new Regex("^[a-zA-Z0-9]+@example\\.com$");
    }
}
