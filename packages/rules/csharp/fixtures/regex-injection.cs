using System;

namespace Fixtures
{
    public class RegexInjection
    {
        public bool Search(string text)
        {
            string p;
            p = Request.QueryString["p"];
            return System.Text.RegularExpressions.Regex.IsMatch(text, p); // expect-finding: cs.regex-injection covers: System.Text.RegularExpressions
        }

        // Hardened: escaped.
        public bool SearchSafe(string text)
        {
            string p;
            p = Regex.Escape(Request.QueryString["p"]);
            return System.Text.RegularExpressions.Regex.IsMatch(text, p);
        }
    }
}
