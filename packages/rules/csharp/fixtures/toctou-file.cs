using System.IO;

namespace Fixtures
{
    public class Toctou
    {
        public void Save(string p, string data)
        {
            if (!File.Exists(p))
            {
                File.WriteAllText(p, data); // expect-finding: cs.toctou-file covers: System.IO.File
            }
        }

        // Hardened: CreateNew fails if the file exists.
        public void SaveSafe(string p)
        {
            new FileStream(p, FileMode.CreateNew).Dispose();
        }
    }
}
