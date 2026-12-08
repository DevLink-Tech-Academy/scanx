<?php
function generateResetToken() {
    return md5(mt_rand()); // expect-finding: php.insecure-random expect-finding: php.weak-hash-md5
}
// Hardened: random_bytes for secrets; rand for non-security use.
function generateResetTokenSafe() {
    return bin2hex(random_bytes(16));
}
function pickColor() {
    return rand(0, 5);
}
// Depth: each generator alone.
function makeCsrfToken() {
    return (string) mt_rand(); // expect-finding: php.insecure-random covers: mt_rand / rand
}
function makeSessionId() {
    return uniqid(); // expect-finding: php.insecure-random covers: uniqid
}
function makeApiKey() {
    return str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'); // expect-finding: php.insecure-random covers: str_shuffle
}
function makeApiKeySafe() {
    return bin2hex(random_bytes(32));
}
