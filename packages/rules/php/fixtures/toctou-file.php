<?php
function save($p, $data) {
    if (!file_exists($p)) {
        file_put_contents($p, $data); // expect-finding: php.toctou-file covers: PHP filesystem functions
    }
}
// Hardened: exclusive create mode.
function saveSafe($p, $data) {
    $f = fopen($p, 'x');
    fwrite($f, $data);
}
