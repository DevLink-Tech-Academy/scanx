using System.IO;

namespace Fixtures
{
    public class FileUploadPath
    {
        public void SaveIt(HttpPostedFile file)
        {
            file.SaveAs("C:\\uploads\\" + file.FileName); // expect-finding: cs.file-upload-path covers: System.Web HttpPostedFile
        }

        public void SaveCore(IFormFile upload)
        {
            new FileStream(Path.Combine("C:\\uploads", upload.FileName), FileMode.Create); // expect-finding: cs.file-upload-path covers: ASP.NET Core IFormFile
        }

        // Hardened: GetFileName.
        public void SaveSafe(HttpPostedFile file)
        {
            file.SaveAs("C:\\uploads\\" + Path.GetFileName(file.FileName));
        }
    }
}
