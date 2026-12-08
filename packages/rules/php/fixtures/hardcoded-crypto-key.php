<?php
function encrypt($data, $iv) {
    return openssl_encrypt($data, 'aes-256-gcm', '0123456789abcdef', 0, $iv); // expect-finding: php.hardcoded-crypto-key covers: OpenSSL
}
function mac($data) {
    return hash_hmac('sha256', $data, 'hmac-secret'); // expect-finding: php.hardcoded-crypto-key covers: hash_hmac
}
// Hardened: key from the environment.
function macSafe($data) {
    return hash_hmac('sha256', $data, getenv('HMAC_KEY'));
}
// Phase 4 depth: firebase/php-jwt signing / verification key literal.
function jwtSign($payload) {
    return JWT::encode($payload, 'jwt-signing-secret', 'HS256'); // expect-finding: php.hardcoded-crypto-key covers: firebase/php-jwt
}
function jwtSignFq($payload) {
    return \Firebase\JWT\JWT::encode($payload, 'jwt-signing-secret', 'HS256'); // expect-finding: php.hardcoded-crypto-key covers: firebase/php-jwt
}
function jwtVerify($token) {
    return JWT::decode($token, new Key('jwt-signing-secret', 'HS256')); // expect-finding: php.hardcoded-crypto-key covers: firebase/php-jwt
}
// Hardened: the key from the environment.
function jwtSafe($payload, $token) {
    $t = JWT::encode($payload, getenv('JWT_SECRET'), 'HS256');
    return JWT::decode($token, new Key($_ENV['JWT_SECRET'], 'HS256'));
}
// Safe: an asymmetric verification key given as a literal is a public key.
function jwtVerifyRsaPublic($token) {
    return JWT::decode($token, new Key("-----BEGIN PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", 'RS256'));
}
// Safe: an unrelated Key value object.
function cacheKey() {
    return new Key('users', 'list');
}
// Phase 4 depth: libsodium with a literal key.
function sodiumSeal($msg, $nonce, $ad) {
    $a = sodium_crypto_secretbox($msg, $nonce, 'k3y-that-is-exactly-32-bytes-long'); // expect-finding: php.hardcoded-crypto-key covers: sodium
    $b = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($msg, $ad, $nonce, 'k3y-that-is-exactly-32-bytes-long'); // expect-finding: php.hardcoded-crypto-key covers: sodium
    $c = sodium_crypto_secretbox_open($msg, $nonce, 'k3y-that-is-exactly-32-bytes-long'); // expect-finding: php.hardcoded-crypto-key covers: sodium
    $d = sodium_crypto_auth($msg, 'k3y-that-is-exactly-32-bytes-long'); // expect-finding: php.hardcoded-crypto-key covers: sodium
    return [$a, $b, $c, $d];
}
// Hardened: a generated or environment-provided key.
function sodiumSafe($msg, $nonce, $ad) {
    $key = sodium_crypto_secretbox_keygen();
    $c = sodium_crypto_secretbox_open($msg, $nonce, $key);
    $d = sodium_crypto_auth($msg, $key);
    $a = sodium_crypto_secretbox($msg, $nonce, $key);
    $b = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($msg, $ad, $nonce, base64_decode(getenv('AEAD_KEY')));
    return [$a, $b];
}
