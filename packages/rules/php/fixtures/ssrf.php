<?php
// Vulnerable: user-controlled URL fetched server-side.
function ssrfFileGetContents() {
    return file_get_contents($_GET['url']); // expect-finding: php.ssrf expect-finding: php.path-traversal covers: file_get_contents
}
function ssrfCurlInit() {
    $ch = curl_init($_GET['url']); // expect-finding: php.ssrf covers: cURL
    return curl_exec($ch);
}
function ssrfCurlSetopt($ch) {
    curl_setopt($ch, CURLOPT_URL, $_POST['target']); // expect-finding: php.ssrf
}
// Hardened: fixed URL.
function ssrfSafe() {
    return file_get_contents("https://api.example.com/status");
}
// Depth phase 2: Guzzle.
function guzzleRequest($guzzle) {
    return $guzzle->request('GET', $_GET['url']); // expect-finding: php.ssrf covers: Guzzle
}
function guzzleGet($guzzle) {
    return $guzzle->get($_GET['url']); // expect-finding: php.ssrf covers: Guzzle
}
function guzzleInline() {
    return (new \GuzzleHttp\Client(['timeout' => 2]))->get($_GET['url']); // expect-finding: php.ssrf
}
function guzzleInlineRequest() {
    return (new GuzzleHttp\Client())->request('GET', $_GET['url']); // expect-finding: php.ssrf
}
function guzzleBaseUri() {
    return new Client(['timeout' => 2, 'base_uri' => $_POST['api']]); // expect-finding: php.ssrf covers: Guzzle
}
// Safe: fixed URLs, and ordinary receivers of get() / request().
function guzzleSafe($client, $cache, $form) {
    $client->get('https://api.example.com/status');
    $client->request('GET', 'https://api.example.com/status');
    $cache->get($_GET['url']);
    $form->request('GET', $_GET['url']);
    return new Client(['base_uri' => 'https://api.example.com']);
}
// Depth phase 2: Symfony HttpClient.
function symfonyHttpClient($httpClient, $request) {
    return $httpClient->request('GET', $request->get('url')); // expect-finding: php.ssrf covers: Symfony HttpClient
}
function symfonyHttpClientSafe($httpClient) {
    return $httpClient->request('GET', 'https://api.example.com/status');
}
// Depth phase 2: Laravel Http facade.
function laravelHttp($request) {
    return Http::get($request->input('url')); // expect-finding: php.ssrf covers: Laravel Http
}
function laravelHttpPost($request) {
    return Http::post($request->input('hook'), ['ok' => true]); // expect-finding: php.ssrf covers: Laravel Http
}
// Safe: a fixed URL; the request data is only in the body.
function laravelHttpSafe($request) {
    return Http::post('https://api.example.com/hook', ['q' => $request->input('q')]);
}
// Safe: Predis / cache clients named $client / $this->client — get()/delete() are key lookups, not HTTP.
function predisSafe() {
    $client = new Predis\Client();
    $client->get($_GET['key']);
    $client->delete($_GET['key']);
    return $client;
}
class CacheCtl {
    private $client;
    public function show() {
        return $this->client->get($_GET['id']);
    }
}
