<?php
function rep() {
    return str_repeat("x", (int) $_GET['n']); // expect-finding: php.tainted-allocation covers: str_repeat
}
// Hardened: clamped.
function repSafe() {
    return str_repeat("x", min((int) $_GET['n'], 100));
}
// Depth: array_fill / str_pad sizes.
function fill() {
    return array_fill(0, (int) $_GET['n'], 0); // expect-finding: php.tainted-allocation covers: array_fill / str_pad
}
function fillSafe() {
    return array_fill(0, min((int) $_GET['n'], 100), 0);
}
// Depth phase 5: range() materializes every element up to a request-controlled bound.
function rangeAlloc() {
    return range(0, (int) $_GET['n']); // expect-finding: php.tainted-allocation covers: range
}
function rangeSafe() {
    return range(0, min((int) $_GET['n'], 100));
}
function rangeConst() {
    return range(0, 10);
}
