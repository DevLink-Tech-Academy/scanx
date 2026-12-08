<?php
function login($token) {
    setcookie('sid', $token, 0, '/', '', false, true); // expect-finding: php.insecure-cookie covers: setcookie
    setcookie('pref', $token, 0, '/', '', true, false); // expect-finding: php.insecure-cookie
    ini_set('session.cookie_secure', '0'); // expect-finding: php.insecure-cookie covers: session ini settings
}
// Hardened.
function loginSafe($token) {
    setcookie('sid', $token, 0, '/', '', true, true);
    ini_set('session.cookie_secure', '1');
}

// Plan 12 Task 6: setcookie without httponly (the default is false).
setcookie("prefs", "dark"); // expect-finding: php.insecure-cookie
setcookie("sid", $v, ['expires' => 0, 'secure' => true]); // expect-finding: php.insecure-cookie
setcookie("sid2", $v, ['expires' => 0, 'secure' => true, 'httponly' => true]);
setcookie("sid3", $v, 0, "/", "", true, true);
// Final review I5: a deletion (empty value, past expiry) carries no secret.
setcookie("sid", "", time() - 3600);
setcookie("sid", "", time() - 3600, "/");

// Phase 4 depth: Laravel cookie() helper / Cookie facade and session config.
function laravelCookie($token) {
    $a = cookie('sid', $token, 60, '/', null, false, true); // expect-finding: php.insecure-cookie covers: Laravel cookie()
    $b = cookie('sid', $token, 60, '/', null, true, false); // expect-finding: php.insecure-cookie covers: Laravel cookie()
    $c = Cookie::make('sid', $token, 60, '/', null, false, true); // expect-finding: php.insecure-cookie covers: Laravel cookie()
    return [$a, $b, $c];
}
function laravelSessionConfig() {
    return ['driver' => 'file', 'lifetime' => 120, 'expire_on_close' => false, 'secure' => false, 'http_only' => true]; // expect-finding: php.insecure-cookie covers: Laravel cookie()
}
function laravelSessionConfigNoHttpOnly() {
    return ['lifetime' => 120, 'expire_on_close' => false, 'secure' => true, 'http_only' => false]; // expect-finding: php.insecure-cookie covers: Laravel cookie()
}
function laravelQueue($token) {
    Cookie::queue('sid', $token, 60, '/', null, true, false); // expect-finding: php.insecure-cookie covers: Laravel cookie()
    Cookie::queue('sid', $token, 60, '/', null, true, true);
}
// Hardened: Laravel secure cookies and session config.
function laravelCookieSafe($token) {
    $a = cookie('sid', $token, 60, '/', null, true, true);
    $b = cookie('sid', $token, 60);
    return [$a, $b];
}
function laravelSessionConfigSafe() {
    return ['driver' => 'file', 'lifetime' => 120, 'expire_on_close' => false, 'secure' => env('SESSION_SECURE_COOKIE', true), 'http_only' => true];
}
// Safe: a 'secure' => false key outside session config.
function mailerConfig() {
    return ['host' => 'smtp.example.com', 'secure' => false];
}

// Phase 4 depth: Symfony HttpFoundation Cookie.
function symfonyCookie($token) {
    $a = Cookie::create('sid', $token)->withSecure(false); // expect-finding: php.insecure-cookie covers: Symfony Cookie
    $b = Cookie::create('sid', $token)->withHttpOnly(false); // expect-finding: php.insecure-cookie covers: Symfony Cookie
    $c = new Cookie('sid', $token, 0, '/', null, false, true); // expect-finding: php.insecure-cookie covers: Symfony Cookie
    $d = new Cookie('sid', $token, 0, '/', null, true, false); // expect-finding: php.insecure-cookie covers: Symfony Cookie
    $e = Cookie::create('sid', $token, 0, '/', null, false); // expect-finding: php.insecure-cookie covers: Symfony Cookie
    return [$a, $b, $c, $d, $e];
}
// Hardened: Symfony Cookie secure and HttpOnly.
function symfonyCookieSafe($token) {
    $a = Cookie::create('sid', $token)->withSecure(true)->withHttpOnly(true);
    $b = new Cookie('sid', $token, 0, '/', null, true, true);
    $c = Cookie::create('sid', $token, 0, '/', null, true, true);
    return [$a, $b, $c];
}

// Phase 4 depth: session_set_cookie_params with Secure / HttpOnly off.
function sessionParams() {
    session_set_cookie_params(['lifetime' => 0, 'secure' => false, 'httponly' => true]); // expect-finding: php.insecure-cookie covers: session_set_cookie_params
    session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => false]); // expect-finding: php.insecure-cookie covers: session_set_cookie_params
    session_set_cookie_params(0, '/', '', false, true); // expect-finding: php.insecure-cookie covers: session_set_cookie_params
}
// Hardened: both flags on.
function sessionParamsSafe() {
    session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    session_set_cookie_params(0, '/', '', true, true);
}
