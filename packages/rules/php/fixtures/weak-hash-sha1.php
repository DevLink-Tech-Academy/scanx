<?php
// Vulnerable: sha1() is cryptographically broken for security-sensitive use.
function weakSha1Vulnerable($x) {
    return sha1($x); // expect-finding: php.weak-hash-sha1 covers: sha1()
}

// Hardened: use a strong, modern hash algorithm instead.
function weakSha1Safe($x) {
    return hash('sha256', $x);
}

// Phase 4 depth: hash() / hash_init() with 'sha1'. sha1_file() / hash_file()
// hash file contents by construction (checksums) and stay clean.
function weakSha1Api($x, $path) {
    $a = hash('sha1', $x); // expect-finding: php.weak-hash-sha1 covers: hash('sha1')
    $ctx = hash_init('sha1'); // expect-finding: php.weak-hash-sha1 covers: hash('sha1')
    $b = sha1_file($path);
    $c = hash_file('SHA1', $path);
    return [$a, $ctx, $b, $c];
}
// Hardened: the same APIs with SHA-256 / SHA-512.
function strongSha1Api($x, $path) {
    $ctx = hash_init('sha512');
    return [hash('sha256', $x), hash_file('sha256', $path), $ctx];
}
// Safe: an ordinary method named hash on a non-crypto receiver.
function nonCryptoSha1($router, $x) {
    return $router->hash('sha1', $x);
}
// Safe: sha1_file / hash_file hash a file's contents (asset versioning, checksums).
function fileSig($p) {
    return sha1_file($p);
}
function fileSigHash($p) {
    return hash_file('sha1', $p);
}
