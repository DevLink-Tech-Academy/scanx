import java.io.*;
import org.springframework.web.multipart.MultipartFile;

class FileUploadPath {
  void save(MultipartFile file) throws Exception {
    String name = file.getOriginalFilename();
    file.transferTo(new File("/srv/uploads/" + name)); // expect-finding: java.file-upload-path  covers: Spring MultipartFile
  }
  void saveStream(MultipartFile upload) throws Exception {
    new FileOutputStream("/srv/uploads/" + upload.getOriginalFilename()); // expect-finding: java.file-upload-path
  }
  // Hardened: server-generated name.
  void saveSafe(MultipartFile file) throws Exception {
    file.transferTo(new File("/srv/uploads/" + java.util.UUID.randomUUID()));
  }
  // Depth (phase 3): Servlet 3 Part — the client file name picks the write target.
  void servletPart(javax.servlet.http.Part part) throws Exception {
    String fileName = part.getSubmittedFileName();
    part.write("/srv/uploads/" + fileName); // expect-finding: java.file-upload-path  covers: Servlet Part
  }
  void servletPartSafe(javax.servlet.http.Part part, java.io.Writer out) throws Exception {
    part.write("/srv/uploads/" + java.util.UUID.randomUUID());
    out.write(part.getSubmittedFileName());
  }
  // Depth (phase 3): Apache Commons FileUpload FileItem.
  void commonsItem(org.apache.commons.fileupload.FileItem fileItem) throws Exception {
    fileItem.write(new File("/srv/uploads", fileItem.getName())); // expect-finding: java.file-upload-path  covers: Apache Commons FileUpload
  }
  void commonsItemSafe(org.apache.commons.fileupload.FileItem fileItem, Product product) throws Exception {
    fileItem.write(new File("/srv/uploads", FilenameUtils.getName(fileItem.getName())));
    new File("/srv/catalog", product.getName());
  }
}
