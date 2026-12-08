<?php
function unzip($zip, $dest) {
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        file_put_contents($dest . '/' . $name, $zip->getFromIndex($i)); // expect-finding: php.zip-slip covers: ZipArchive
    }
}

// Hardened: rejects traversal.
function unzipSafe($zip, $dest) {
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        if (strpos($name, '..') !== false) {
            continue;
        }
        file_put_contents($dest . '/' . $name, $zip->getFromIndex($i));
    }
}
