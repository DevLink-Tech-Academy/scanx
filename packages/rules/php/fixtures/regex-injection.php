<?php
function search($text) {
    return preg_match($_GET['re'], $text); // expect-finding: php.regex-injection covers: PCRE preg_*
}
// Hardened: quoted.
function searchSafe($text) {
    return preg_match('/' . preg_quote($_GET['re'], '/') . '/', $text);
}
// Phase 1 depth: multibyte ereg functions.
function mbSearch($text) {
    return mb_ereg($_GET['re'], $text); // expect-finding: php.regex-injection covers: mb_ereg
}
function mbReplace($text) {
    return mb_ereg_replace($_POST['re'], '', $text); // expect-finding: php.regex-injection covers: mb_ereg
}
// Hardened: constant pattern, user data only as the subject.
function mbSearchSafe() {
    return mb_eregi('^[a-z]+$', $_GET['name']);
}
