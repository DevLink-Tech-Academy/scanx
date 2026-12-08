<?php
function readIt() {
    readfile("/srv/data/" . $_GET['f']); // expect-finding: php.path-traversal covers: readfile
}
function linesIt() {
    return file($_POST['p']); // expect-finding: php.path-traversal
}
function deleteIt() {
    unlink("/srv/data/" . $_GET['name']); // expect-finding: php.path-traversal covers: unlink
}
function showIt() {
    highlight_file($_GET['src']); // expect-finding: php.path-traversal
}
// Hardened: basename strips directories.
function readSafe() {
    readfile("/srv/data/" . basename($_GET['f']));
}
// Phase 3: Laravel Storage facade and response()->download.
function storageGet($request) {
    return Storage::get('docs/' . $request->input('file')); // expect-finding: php.path-traversal covers: Laravel Storage
}
function storageDownload($request) {
    return Storage::download($request->input('file')); // expect-finding: php.path-traversal covers: Laravel Storage
}
function responseDownload($request) {
    return response()->download(storage_path('app/' . $request->input('file'))); // expect-finding: php.path-traversal covers: Laravel Storage
}
// Safe: constant path, basename, and an ordinary cache get of request data.
function storageSafe($request, $cache) {
    Storage::get('docs/terms.pdf');
    Storage::download('docs/' . basename($request->input('file')));
    response()->download(storage_path('app/report.pdf'));
    return $cache->get($request->input('key'));
}
// Phase 3: Symfony BinaryFileResponse / AbstractController::file.
function binaryResponse($request) {
    return new BinaryFileResponse('/srv/files/' . $request->get('name')); // expect-finding: php.path-traversal covers: Symfony BinaryFileResponse
}
class DownloadController extends AbstractController {
    public function download($request) {
        return $this->file('/srv/files/' . $request->get('name')); // expect-finding: php.path-traversal covers: Symfony BinaryFileResponse
    }
    public function downloadSafe($request) {
        new BinaryFileResponse('/srv/files/manual.pdf');
        return $this->file('/srv/files/' . basename($request->get('name')));
    }
}
// Phase 3: SplFileObject / SplFileInfo.
function splOpen() {
    $f = new SplFileObject('/srv/data/' . $_GET['f']); // expect-finding: php.path-traversal covers: SplFileObject
    return $f->fgets();
}
function splInfo() {
    $info = new SplFileInfo($_GET['f']); // expect-finding: php.path-traversal covers: SplFileObject
    return $info->getSize();
}
function splSafe() {
    $f = new SplFileObject('/srv/data/config.ini');
    $info = new SplFileInfo('/srv/data/' . basename($_GET['f']));
    return $f->fgets() . $info->getSize();
}
