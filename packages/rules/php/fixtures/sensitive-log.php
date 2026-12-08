<?php
function login() {
    error_log("login " . $_POST['user'] . " " . $_POST['password']); // expect-finding: php.sensitive-log covers: error_log
}
// Hardened: non-sensitive field.
function loginSafe() {
    error_log("login " . $_POST['user']);
}

// Plan 12 Task 12: a property named like a secret reaches a log; masked is fine.
function audit($user) {
    Log::info("user " . $user->email . " token " . $user->token); // expect-finding: php.sensitive-log covers: Laravel Log
    Log::info("card " . mask($user->card_number));
}

// Depth: syslog and a PSR-3 / Monolog logger.
function sysAudit() {
    syslog(LOG_INFO, "reset " . $_POST['token']); // expect-finding: php.sensitive-log covers: syslog
}
function psrAudit($logger) {
    $logger->warning("login " . $_POST['password']); // expect-finding: php.sensitive-log covers: Monolog / PSR-3
    $logger->warning("login " . $_POST['user']);
}
