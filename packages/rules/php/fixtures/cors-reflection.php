<?php
function reflect() {
    header("Access-Control-Allow-Origin: " . $_SERVER['HTTP_ORIGIN']); // expect-finding: php.cors-reflection covers: header()
}
// Hardened: fixed origin.
function fixed() {
    header("Access-Control-Allow-Origin: https://app.example.com");
}
// Depth phase 2: Symfony Response headers bag.
function symfonyReflect($request, $response) {
    $response->headers->set('Access-Control-Allow-Origin', $request->headers->get('Origin')); // expect-finding: php.cors-reflection covers: Symfony Response headers
    return $response;
}
// Safe: a fixed origin; the Origin echoed into an unrelated header.
function symfonyFixed($request, $response) {
    $response->headers->set('Access-Control-Allow-Origin', 'https://app.example.com');
    $response->headers->set('X-Seen-Origin', $request->headers->get('Origin'));
    return $response;
}
// Depth phase 2: Laravel response()->header().
function laravelReflect($request) {
    return response()->json(['ok' => true])->header('Access-Control-Allow-Origin', $request->header('Origin')); // expect-finding: php.cors-reflection covers: Laravel response()->header()
}
function laravelFixed($request) {
    return response()->json(['ok' => true])->header('Access-Control-Allow-Origin', 'https://app.example.com');
}
