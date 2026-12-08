<?php
// Vulnerable: user-controlled data reaches eval().
function codeInjectionVulnerable() {
    $expr = $_POST['x'];
    eval($expr); // expect-finding: php.code-injection covers: eval
}

// Hardened: no user input ever reaches eval(); only a fixed literal is evaluated.
function codeInjectionSafe() {
    eval('return 1;');
}

// Plan 7 Task 7: assert() of a string evaluates it (PHP < 8).
function assertInjection() {
    assert($_GET['check']); // expect-finding: php.code-injection covers: assert
}

// Depth: create_function compiles its body argument (PHP < 8).
function createFunctionInjection() {
    return create_function('$a', $_GET['body']); // expect-finding: php.code-injection covers: create_function
}
function createFunctionSafe() {
    return create_function('$a', 'return $a * 2;');
}
