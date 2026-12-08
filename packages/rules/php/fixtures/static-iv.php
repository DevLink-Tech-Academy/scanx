<?php
function literalIv($data, $key) {
    return openssl_encrypt($data, 'aes-256-cbc', $key, 0, '0000000000000000'); // expect-finding: php.static-iv covers: OpenSSL
}
// Hardened: random IV.
function randomIv($data, $key) {
    return openssl_encrypt($data, 'aes-256-cbc', $key, 0, random_bytes(16));
}
// Phase 4 depth: phpseclib setIV with a literal.
function phpseclibLiteralIv($aes) {
    $aes->setIV('abcdefghijklmnop'); // expect-finding: php.static-iv covers: phpseclib
}
// Hardened: a random IV per message.
function phpseclibRandomIv($aes) {
    $aes->setIV(random_bytes(16));
}
