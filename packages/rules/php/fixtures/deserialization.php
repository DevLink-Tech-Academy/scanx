<?php
function restore() {
    return unserialize($_COOKIE['cart']); // expect-finding: php.deserialization covers: unserialize
}
// Hardened: JSON, or unserialize restricted to no classes.
function restoreJson() {
    return json_decode($_COOKIE['cart'], true);
}
// Phase 3: igbinary.
function restoreIgbinary() {
    return igbinary_unserialize(base64_decode($_COOKIE['cart'])); // expect-finding: php.deserialization covers: igbinary
}
function restoreIgbinarySafe() {
    return igbinary_unserialize(file_get_contents('/var/cache/app/routes.bin'));
}
// Phase 3: a request-chosen phar:// path triggers metadata deserialization in any file function.
function pharExists() {
    return file_exists('phar://' . $_GET['archive']); // expect-finding: php.deserialization covers: phar stream wrapper
}
function pharRead() {
    $p = $_GET['p'];
    return is_file("phar://{$p}/manifest.json"); // expect-finding: php.deserialization covers: phar stream wrapper
}
// Safe: an application-owned phar, and a request path without the phar:// wrapper.
function pharSafe() {
    $a = file_exists('phar://' . __DIR__ . '/app.phar');
    $b = file_exists('/srv/data/' . $_GET['f']);
    return $a && $b;
}
