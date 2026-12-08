import * as fs from "fs";
import * as path from "path";
// multer: the client names the file; that name must never pick the path.
function saveUpload(req: any) {
  const name = req.file.originalname;
  fs.writeFileSync(path.join("/srv/uploads", name), req.file.buffer); // expect-finding: js.file-upload-path covers: multer
}
function saveMany(file: any) {
  fs.renameSync(file.path, "/srv/uploads/" + file.originalname); // expect-finding: js.file-upload-path
}
// Hardened: basename + server-chosen directory.
function saveSafe(file: any) {
  fs.writeFileSync(path.join("/srv/uploads", path.basename(file.originalname)), file.buffer);
}
// Depth parity (phase 3): express-fileupload moves the upload with mv(dest).
function fileUploadMv(req: any) {
  const avatar = req.files.avatar;
  avatar.mv("/srv/uploads/" + req.files.avatar.name); // expect-finding: js.file-upload-path covers: express-fileupload
}
// Hardened: a server-chosen / basename destination.
function fileUploadMvSafe(req: any, crypto: any) {
  req.files.avatar.mv("/srv/uploads/" + crypto.randomUUID());
  req.files.avatar.mv(path.join("/srv/uploads", path.basename(req.files.avatar.name)));
}
// Depth parity (phase 3): formidable's client-supplied originalFilename.
function formidableSave(file: any) {
  fs.renameSync(file.filepath, path.join("/srv/uploads", file.originalFilename)); // expect-finding: js.file-upload-path covers: formidable
}
// Hardened: basename; the server-generated newFilename.
function formidableSafe(file: any) {
  fs.renameSync(file.filepath, path.join("/srv/uploads", path.basename(file.originalFilename)));
  fs.renameSync(file.filepath, path.join("/srv/uploads", file.newFilename));
}
// Depth parity (phase 3): busboy's on('file') info.filename.
function busboyUpload(bb: any) {
  bb.on("file", (field: string, stream: any, info: any) => {
    stream.pipe(fs.createWriteStream(path.join("/srv/uploads", info.filename))); // expect-finding: js.file-upload-path covers: busboy
  });
}
// Hardened: basename of the client name.
function busboyUploadSafe(bb: any) {
  bb.on("file", (field: string, stream: any, info: any) => {
    stream.pipe(fs.createWriteStream(path.join("/srv/uploads", path.basename(info.filename))));
  });
}
