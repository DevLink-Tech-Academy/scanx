using System;
using System.IO;
using System.Xml;

namespace Fixtures
{
    public class InsecureTempfile
    {
        public string Make()
        {
            return Path.GetTempFileName(); // expect-finding: cs.insecure-tempfile covers: System.IO.Path
        }

        // Hardened: a private directory with a random name.
        public string Safe(string privateDir)
        {
            return Path.Combine(privateDir, Path.GetRandomFileName());
        }
    }
}
