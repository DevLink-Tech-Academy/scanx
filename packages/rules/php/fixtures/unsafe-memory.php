<?php
function buf() {
    return FFI::new('char[' . $_GET['n'] . ']'); // expect-finding: php.unsafe-memory covers: FFI
}
// Hardened: constant size.
function bufSafe() {
    return FFI::new('char[256]');
}
