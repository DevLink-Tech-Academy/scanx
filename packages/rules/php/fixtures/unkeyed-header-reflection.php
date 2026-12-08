<?php
function link() {
    $host = $_SERVER['HTTP_X_FORWARDED_HOST'];
    header('Location: https://' . $host . '/home'); // expect-finding: php.unkeyed-header-reflection covers: header()
}
function base() {
    echo '<base href="https://' . $_SERVER['HTTP_X_FORWARDED_HOST'] . '/">'; // expect-finding: php.unkeyed-header-reflection covers: echo
}
// Hardened: a configured origin.
function linkSafe($configured) {
    header('Location: https://' . $configured . '/home');
}
