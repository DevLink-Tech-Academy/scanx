<?php
function handle($e) {
    echo $e->getTraceAsString(); // expect-finding: php.stacktrace-exposure covers: echo
}
// Hardened: generic message; the trace goes to the log.
function handleSafe($e) {
    error_log($e->getTraceAsString());
    echo "Internal error";
}
// Depth: debug dumpers.
function dumpIt($e) {
    print_r($e->getTraceAsString()); // expect-finding: php.stacktrace-exposure covers: print_r / var_dump
}
// Depth phase 2: Laravel JSON response.
function laravelHandler($e) {
    return response()->json(['error' => 'failed', 'trace' => $e->getTrace()], 500); // expect-finding: php.stacktrace-exposure covers: Laravel JSON response
}
function laravelHandlerSafe($e) {
    logger()->error($e->getTraceAsString());
    return response()->json(['error' => 'Internal error'], 500);
}
// Depth phase 2: Symfony Response / JsonResponse.
function symfonyHandler($e) {
    return new Response($e->getTraceAsString(), 500); // expect-finding: php.stacktrace-exposure covers: Symfony Response
}
function symfonyJsonHandler($e) {
    return new JsonResponse(['trace' => $e->getTrace()], 500); // expect-finding: php.stacktrace-exposure covers: Symfony Response
}
function symfonyHandlerSafe($e, $logger) {
    $logger->error($e->getTraceAsString());
    return new JsonResponse(['error' => 'Internal error'], 500);
}
