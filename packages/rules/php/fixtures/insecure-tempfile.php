<?php
function scratch() {
    return fopen('/tmp/report.csv', 'w'); // expect-finding: php.insecure-tempfile covers: fopen
}
// Hardened: tmpfile() is created unique and removed on close.
function scratchSafe() {
    return tmpfile();
}
// Depth: file_put_contents into the shared temp directory.
function dump($data) {
    file_put_contents('/tmp/export.json', $data); // expect-finding: php.insecure-tempfile covers: file_put_contents
}
function dumpSafe($data) {
    file_put_contents(tempnam(sys_get_temp_dir(), 'exp'), $data);
}
