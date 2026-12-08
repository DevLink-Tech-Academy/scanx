<?php
function boot() {
    ini_set('display_errors', '1'); // expect-finding: php.debug-enabled covers: display_errors
    ini_set("display_errors", "On"); // expect-finding: php.debug-enabled
}
// Hardened.
function bootSafe() {
    ini_set('display_errors', '0');
}
// Depth phase 5: Laravel config/app.php and the Symfony front controller.
function laravelConfig() {
    return [ // expect-finding: php.debug-enabled covers: Laravel app.debug
        'name' => env('APP_NAME', 'Laravel'),
        'debug' => true,
    ];
}
function laravelConfigEnvDefault() {
    return ['debug' => (bool) env('APP_DEBUG', true)]; // expect-finding: php.debug-enabled
}
function laravelConfigSafe() {
    return ['debug' => (bool) env('APP_DEBUG', false), 'log' => ['debug' => false]];
}
// Final review M6: a 'debug' key in an ordinary options array is not a config file's return.
function httpOptions() {
    $opts = ['verbose' => 1, 'debug' => true];
    return $opts;
}
function symfonyFront() {
    $kernel = new Kernel('dev', true); // expect-finding: php.debug-enabled covers: Symfony Kernel
    Debug::enable(); // expect-finding: php.debug-enabled
    return $kernel;
}
function symfonyFrontSafe() {
    if ($_SERVER['APP_DEBUG']) {
        umask(0000);
        Debug::enable();
    }
    $kernel = new Kernel($_SERVER['APP_ENV'], (bool) $_SERVER['APP_DEBUG']);
    $prod = new Kernel('prod', false);
    return [$kernel, $prod];
}
