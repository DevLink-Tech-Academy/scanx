<?php
function des($data, $key) {
    return openssl_encrypt($data, 'des-cbc', $key); // expect-finding: php.weak-cipher covers: OpenSSL
}
function ecb($data, $key) {
    return openssl_encrypt($data, 'aes-128-ecb', $key); // expect-finding: php.weak-cipher
}
// Depth: the removed mcrypt API.
function legacyMcrypt($data, $key) {
    return mcrypt_encrypt(MCRYPT_DES, $key, $data, MCRYPT_MODE_ECB); // expect-finding: php.weak-cipher covers: mcrypt
}
// Hardened: authenticated mode.
function gcm($data, $key, $iv, &$tag) {
    return openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
}
// Phase 4 depth: phpseclib broken ciphers and ECB mode.
function phpseclibWeak() {
    $a = new DES('cbc'); // expect-finding: php.weak-cipher covers: phpseclib
    $b = new \phpseclib3\Crypt\TripleDES('cbc'); // expect-finding: php.weak-cipher covers: phpseclib
    $c = new RC4(); // expect-finding: php.weak-cipher covers: phpseclib
    $d = new Blowfish('cbc'); // expect-finding: php.weak-cipher covers: phpseclib
    $e = new AES('ecb'); // expect-finding: php.weak-cipher covers: phpseclib
    $f = new \phpseclib\Crypt\AES();
    $f->setMode('ecb'); // expect-finding: php.weak-cipher covers: phpseclib
    $g = new Crypt_DES(); // expect-finding: php.weak-cipher covers: phpseclib
    return [$a, $b, $c, $d, $e, $f, $g];
}
// Hardened: phpseclib AES in an authenticated mode.
function phpseclibStrong() {
    $a = new AES('gcm');
    $b = new \phpseclib3\Crypt\ChaCha20();
    $b->setMode('gcm');
    return [$a, $b];
}
// Safe: an unrelated setMode on a non-crypto receiver.
function viewMode($grid) {
    $grid->setMode('list');
}
