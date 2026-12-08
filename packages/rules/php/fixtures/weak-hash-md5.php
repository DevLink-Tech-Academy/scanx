<?php
// Vulnerable: md5() is cryptographically broken for security-sensitive use.
function weakHashVulnerable($x) {
    return md5($x); // expect-finding: php.weak-hash-md5 covers: md5()
}

// Hardened: use a strong, modern hash algorithm instead.
function weakHashSafe($x) {
    return hash('sha256', $x);
}

// Phase 4 depth: hash() / hash_init() with 'md5'. md5_file() / hash_file()
// hash file contents by construction (checksums) and stay clean.
function weakHashApi($x, $path) {
    $a = hash('md5', $x); // expect-finding: php.weak-hash-md5 covers: hash('md5')
    $ctx = hash_init('md5'); // expect-finding: php.weak-hash-md5 covers: hash('md5')
    $b = md5_file($path);
    $c = hash_file("MD5", $path);
    return [$a, $ctx, $b, $c];
}
// Hardened: the same APIs with SHA-256.
function strongHashApi($x, $path) {
    $ctx = hash_init('sha256');
    return [hash('sha256', $x), hash_file('sha256', $path), hash_hmac('md5', $x, getenv('K')), $ctx];
}
// Safe: an ordinary method named hash on a non-crypto receiver.
function nonCryptoHash($router, $x) {
    return $router->hash('md5', $x);
}
// Safe: md5_file / hash_file hash a file's contents (asset versioning, checksums).
function assetVersion($p) {
    return md5_file($p);
}
function assetChecksum($p) {
    return hash_file('md5', $p);
}
