<?php
function writeIt() {
    file_put_contents("/srv/out/" . $_GET['name'], "x"); // expect-finding: php.file-write covers: file_put_contents
}
function moveUpload() {
    move_uploaded_file($_FILES['doc']['tmp_name'], "/srv/uploads/" . $_FILES['doc']['name']); // expect-finding: php.file-write covers: move_uploaded_file
}
function copyIt() {
    copy("/tmp/a", $_POST['to']); // expect-finding: php.file-write covers: copy / rename
}
// Hardened: tainted content, fixed path.
function contentOnly() {
    file_put_contents("/srv/out/report.txt", $_POST['body']);
}
// Phase 3: Laravel Storage facade, UploadedFile::storeAs / move with the client's name.
function storagePut($request) {
    Storage::put('exports/' . $request->input('path'), 'x'); // expect-finding: php.file-write covers: Laravel Storage
}
function storeAsClientName($request) {
    $file = $request->file('avatar');
    return $file->storeAs('avatars', $file->getClientOriginalName()); // expect-finding: php.file-write covers: Laravel Storage
}
function laravelMove($request) {
    $file = $request->file('doc');
    $file->move(public_path('docs'), $request->input('name')); // expect-finding: php.file-write covers: Laravel Storage
}
// Safe: server-chosen names, tainted content only, an ordinary move().
function storageSafe($request, $game) {
    Storage::put('exports/report.csv', $request->input('body'));
    $file = $request->file('avatar');
    $file->storeAs('avatars', $file->hashName());
    $file->move(public_path('docs'), basename($file->getClientOriginalName()));
    $game->move('e2', 'e4');
}
// Phase 3: Symfony UploadedFile::move with the client's name.
function symfonyMove($uploadedFile, $dir) {
    $uploadedFile->move($dir, $uploadedFile->getClientOriginalName()); // expect-finding: php.file-write covers: Symfony UploadedFile
}
function symfonyMoveSafe($uploadedFile, $dir) {
    $uploadedFile->move($dir, uniqid() . '.' . $uploadedFile->guessExtension());
}
