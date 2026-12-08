<?php
function legacy($stream) {
    return stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT); // expect-finding: php.weak-tls-version covers: stream socket crypto
}
function legacyCurl($ch) {
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1); // expect-finding: php.weak-tls-version covers: cURL
}
// Hardened: TLS 1.2+.
function modern($stream) {
    return stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
}
// Phase 4 depth: stream context crypto_method.
function legacyContext() {
    return stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT]]); // expect-finding: php.weak-tls-version covers: stream context crypto_method
}
function legacyContextOr() {
    return stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]); // expect-finding: php.weak-tls-version covers: stream context crypto_method
}
function legacyContextDq() {
    return stream_context_create(["ssl" => ["crypto_method" => STREAM_CRYPTO_METHOD_SSLv23_CLIENT]]); // expect-finding: php.weak-tls-version covers: stream context crypto_method
}
function legacyContextOption($ctx) {
    stream_context_set_option($ctx, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_SSLv3_CLIENT); // expect-finding: php.weak-tls-version covers: stream context crypto_method
}
// Hardened: TLS 1.2+ only.
function modernContext($ctx) {
    stream_context_set_option($ctx, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
    return stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]);
}
