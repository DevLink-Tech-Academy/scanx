import * as fs from "fs";
import * as path from "path";

export function unzip(zip: any, dest: string) {
  zip.on("entry", (entry: any) => {
    const target = path.join(dest, entry.path); // expect-finding: js.zip-slip covers: unzipper
    entry.pipe(fs.createWriteStream(target)); // expect-finding: js.zip-slip
  });
}

// yauzl, adm-zip and tar-stream name the entry differently.
export function unzipYauzl(zipfile: any, dest: string) {
  zipfile.on("entry", (entry: any) => {
    fs.mkdirSync(path.join(dest, entry.fileName), { recursive: true }); // expect-finding: js.zip-slip covers: yauzl
  });
}
export function unzipAdm(zip: any, dest: string) {
  for (const zipEntry of zip.getEntries()) {
    fs.writeFileSync(path.resolve(dest, zipEntry.entryName), zipEntry.getData()); // expect-finding: js.zip-slip covers: adm-zip
  }
}
export function untar(extract: any, dest: string) {
  extract.on("entry", (header: any, stream: any, next: any) => {
    stream.pipe(fs.createWriteStream(path.join(dest, header.name))); // expect-finding: js.zip-slip covers: tar-stream
    stream.on("end", next);
  });
}

// Hardened: containment check.
export function unzipSafe(zip: any, dest: string) {
  zip.on("entry", (entry: any) => {
    const target = path.resolve(dest, entry.path);
    if (!target.startsWith(path.resolve(dest) + path.sep)) return entry.autodrain();
    entry.pipe(fs.createWriteStream(target));
  });
}
