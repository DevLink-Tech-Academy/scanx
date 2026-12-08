using System.IO;

namespace Fixtures
{
    public class PathTraversal
    {
        public void ReadIt()
        {
            string name;
            name = Request.QueryString["f"];
            File.ReadAllText(Path.Combine("C:\\data", name)); // expect-finding: cs.path-traversal covers: System.IO.File
        }

        public void StreamIt()
        {
            string p;
            p = Request.Form["p"];
            new FileStream(p, FileMode.Open); // expect-finding: cs.path-traversal covers: FileStream
        }

        public void DeleteIt()
        {
            string p;
            p = Request.QueryString["p"];
            File.Delete(p); // expect-finding: cs.path-traversal covers: System.IO.File
        }

        public object Download()
        {
            string p;
            p = Request.Query["p"];
            return PhysicalFile(p, "application/octet-stream"); // expect-finding: cs.path-traversal covers: ASP.NET Core PhysicalFile
        }

        public void Transmit()
        {
            string p;
            p = Request.QueryString["p"];
            Response.TransmitFile(p); // expect-finding: cs.path-traversal covers: System.Web HttpResponse
        }

        // Phase 3: System.IO.Directory / DirectoryInfo over a request path.
        public void ListIt()
        {
            string dir;
            dir = Request.QueryString["dir"];
            Directory.GetFiles(dir); // expect-finding: cs.path-traversal covers: System.IO.Directory
            Directory.EnumerateFiles(dir, "*.txt"); // expect-finding: cs.path-traversal covers: System.IO.Directory
            Directory.Delete(Path.Combine("C:\\data", dir), true); // expect-finding: cs.path-traversal covers: System.IO.Directory
            new DirectoryInfo(dir).GetFiles(); // expect-finding: cs.path-traversal covers: System.IO.Directory
        }

        // Safe: fixed directories, and a request value that only filters by basename.
        public void ListSafe()
        {
            string pattern;
            pattern = Request.QueryString["q"];
            Directory.GetFiles("C:\\data");
            Directory.EnumerateFiles("C:\\data", "*.txt");
            Directory.Delete(Path.Combine("C:\\data", Path.GetFileName(pattern)), true);
            new DirectoryInfo("C:\\data").GetFiles();
        }

        // Hardened: GetFileName strips directories.
        public void ReadSafe()
        {
            string name;
            name = Path.GetFileName(Request.QueryString["f"]);
            File.ReadAllText(Path.Combine("C:\\data", name));
        }
    }
}
