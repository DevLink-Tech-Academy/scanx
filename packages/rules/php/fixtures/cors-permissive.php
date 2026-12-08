<?php
function api() {
    header('Access-Control-Allow-Origin: *'); // expect-finding: php.cors-permissive covers: header()
}
// Hardened.
function apiSafe() {
    header('Access-Control-Allow-Origin: https://app.example.com');
}
// Depth phase 2: Symfony Response headers bag.
function symfonyApi($response) {
    $response->headers->set('Access-Control-Allow-Origin', '*'); // expect-finding: php.cors-permissive covers: Symfony Response headers
    return $response;
}
// Safe: an allow-listed origin; a wildcard on an unrelated header.
function symfonyApiSafe($response) {
    $response->headers->set('Access-Control-Allow-Origin', 'https://app.example.com');
    $response->headers->set('Access-Control-Allow-Headers', '*');
    return $response;
}
// Depth phase 2: Laravel config/cors.php (reported at the config array).
function laravelCorsConfig() {
    return [ // expect-finding: php.cors-permissive covers: Laravel cors config
        'paths' => ['api/*'],
        'allowed_origins' => ['*'],
        'supports_credentials' => false,
    ];
}
// Safe: an allow-list of origins; a wildcard on allowed_methods.
function laravelCorsConfigSafe() {
    return [
        'paths' => ['api/*'],
        'allowed_methods' => ['*'],
        'allowed_origins' => ['https://app.example.com'],
    ];
}
