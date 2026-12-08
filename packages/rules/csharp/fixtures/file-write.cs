using System.IO;

namespace Fixtures
{
    public class FileWrite
    {
        public void WriteIt()
        {
            string name;
            name = Request.QueryString["name"];
            File.WriteAllText("C:\\out\\" + name, "x"); // expect-finding: cs.file-write covers: System.IO.File
        }

        public void WriterIt()
        {
            string p;
            p = Request.Form["p"];
            new StreamWriter(p); // expect-finding: cs.file-write covers: StreamWriter
        }

        public void Upload(System.Web.HttpPostedFile upload)
        {
            string p;
            p = Request.Form["dest"];
            upload.SaveAs(p); // expect-finding: cs.file-write covers: System.Web HttpPostedFile
        }

        // Phase 3: FileInfo writers and Directory.CreateDirectory over a request path.
        public void FileInfoIt()
        {
            string p;
            p = Request.Form["p"];
            new FileInfo(p).Create(); // expect-finding: cs.file-write covers: System.IO.FileInfo
            new FileInfo("C:\\out\\" + p).CreateText(); // expect-finding: cs.file-write covers: System.IO.FileInfo
            var fi = new FileInfo(p);
            fi.OpenWrite(); // expect-finding: cs.file-write covers: System.IO.FileInfo
            Directory.CreateDirectory(p); // expect-finding: cs.file-write covers: System.IO.FileInfo
        }

        // Safe: fixed paths, a basename under a fixed directory, and other Create / OpenWrite receivers.
        public void FileInfoSafe(Factory factory, BlobClient blob)
        {
            string p;
            p = Request.Form["p"];
            new FileInfo("C:\\out\\report.txt").Create();
            new FileInfo(Path.Combine("C:\\out", Path.GetFileName(p))).CreateText();
            var fi = new FileInfo("C:\\out\\report.txt");
            fi.OpenWrite();
            Directory.CreateDirectory("C:\\out");
            factory.Create(p);
            blob.OpenWrite(p);
            var blobRef = container.GetBlockBlobReference(p);
            blobRef.OpenWrite();
            blobRef.CreateText();
        }

        // Hardened: tainted content, fixed path.
        public void ContentOnly()
        {
            string body;
            body = Request.Form["body"];
            File.WriteAllText("C:\\out\\report.txt", body);
        }
    }
}
