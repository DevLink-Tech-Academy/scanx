<?php
function check($s) {
    return preg_match('/^([a-zA-Z0-9]+)*@example\.com$/', $s); // expect-finding: php.redos covers: PCRE preg_*
}
// Hardened.
function checkSafe($s) {
    return preg_match('/^[a-zA-Z0-9]+@example\.com$/', $s);
}
function possessive($s) {
    return preg_match('/^<!---?[^>-](?:-?+[^-])*+-->/s', $s); // possessive: cannot backtrack
}
// Phase 1 depth: Laravel validation rules with a regex.
function storeSlug($request) {
    $request->validate(['slug' => 'required|regex:/^([a-z0-9]+-?)+$/']); // expect-finding: php.redos covers: Laravel validation regex
}
function storeCode($request) {
    return Validator::make($request->all(), ['code' => ['required', 'regex:/^(\w+\s?)*$/']]); // expect-finding: php.redos covers: Laravel validation regex
}
function storeSlugSafe($request) {
    $request->validate(['slug' => 'required|regex:/^[a-z0-9-]+$/']);
}
function storeLabelSafe($request) {
    $request->validate(['label' => 'required|string|max:40']);
}
