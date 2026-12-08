<?php
function fetchInsecure($url) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // expect-finding: php.cert-validation-disabled covers: cURL
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0); // expect-finding: php.cert-validation-disabled
    return curl_exec($ch);
}
function streamCtx() {
    return stream_context_create(["ssl" => ["verify_peer" => false]]); // expect-finding: php.cert-validation-disabled covers: stream context
}
function guzzle($client, $url) {
    return $client->request('GET', $url, ['verify' => false]); // expect-finding: php.cert-validation-disabled covers: Guzzle
}
function symfonyClient($client, $url) {
    return $client->request('GET', $url, ['verify_peer' => false]); // expect-finding: php.cert-validation-disabled covers: Symfony HttpClient
}
// Hardened: verification on.
function fetchSecure($url) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    return curl_exec($ch);
}
// Phase 4 depth: Laravel Http facade.
function laravelInsecure($url) {
    $a = Http::withoutVerifying()->get($url); // expect-finding: php.cert-validation-disabled covers: Laravel Http
    $b = Http::withHeaders(['X-A' => '1'])->withoutVerifying()->get($url); // expect-finding: php.cert-validation-disabled covers: Laravel Http
    $c = Http::withOptions(['verify' => false])->get($url); // expect-finding: php.cert-validation-disabled covers: Laravel Http
    return [$a, $b, $c];
}
// Hardened: a private CA bundle instead of switching verification off.
function laravelSecure($url) {
    return Http::withOptions(['verify' => '/etc/ssl/private-ca.pem'])->get($url);
}
