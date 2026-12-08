<?php
function remote() {
    return file_get_contents('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: file_get_contents
}
// Hardened: TLS, or loopback.
function remoteTls() {
    return file_get_contents('https://api.example.com/items');
}
function remoteCurl() {
    return curl_init('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: cURL
}
function remoteCurlTls() {
    return curl_init('https://api.example.com/items');
}
function local() {
    return file_get_contents('http://127.0.0.1/health');
}
// Safe: cloud metadata endpoints and the Android emulator host alias.
function metadata() {
    $a = file_get_contents('http://169.254.169.254/latest/meta-data/');
    $b = file_get_contents('http://metadata.google.internal/computeMetadata/v1/');
    return [$a, $b, file_get_contents('http://10.0.2.2:8080/api')];
}
// Phase 4 depth: Guzzle.
function guzzleCleartext($guzzle) {
    $a = $guzzle->get('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Guzzle
    $b = $guzzle->request('POST', 'http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Guzzle
    $c = new Client(['base_uri' => 'http://api.example.com/', 'timeout' => 5]); // expect-finding: php.cleartext-http covers: Guzzle
    $d = (new \GuzzleHttp\Client())->get('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Guzzle
    $e = (new GuzzleHttp\Client())->postAsync('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Guzzle
    $f = new \GuzzleHttp\Client(['base_uri' => 'http://api.example.com/']); // expect-finding: php.cleartext-http covers: Guzzle
    return [$a, $b, $c, $d, $e, $f];
}
// Hardened: TLS, or loopback; a cache keyed by a URL is not a request.
function guzzleTls($guzzle, $cache) {
    $a = $guzzle->get('https://api.example.com/items');
    $b = new Client(['base_uri' => 'https://api.example.com/']);
    $c = new Client(['base_uri' => 'http://localhost:8080/']);
    $d = $cache->get('http://api.example.com/items');
    return [$a, $b, $c, $d];
}
// Phase 4 depth: Laravel Http facade.
function laravelHttpCleartext() {
    $a = Http::get('http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Laravel Http
    $b = Http::post('http://api.example.com/items', ['a' => 1]); // expect-finding: php.cleartext-http covers: Laravel Http
    $c = Http::send('PUT', 'http://api.example.com/items'); // expect-finding: php.cleartext-http covers: Laravel Http
    return [$a, $b, $c];
}
// Hardened: TLS, or loopback.
function laravelHttpTls() {
    $a = Http::get('https://api.example.com/items');
    $b = Http::post('http://127.0.0.1:9000/hook', ['a' => 1]);
    return [$a, $b];
}
