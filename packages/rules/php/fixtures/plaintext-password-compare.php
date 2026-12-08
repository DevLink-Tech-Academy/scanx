<?php
function login($user, $input) {
    if ($user->password == $input) { // expect-finding: php.plaintext-password-compare covers: model property
        return true;
    }
    return $input === $user['password']; // expect-finding: php.plaintext-password-compare covers: row array
}
// Hardened.
function loginSafe($user, $input) {
    return password_verify($input, $user->password_hash);
}
// Review: a null guard is not a password compare.
function guard($user) {
    return $user->password === null;
}
// Phase 4 depth: strcmp / hash_equals on the stored plaintext password.
function loginStrcmp($user, $input, $row) {
    if (strcmp($user->password, $input) === 0) { // expect-finding: php.plaintext-password-compare covers: strcmp / hash_equals
        return true;
    }
    return hash_equals($row['password'], $input); // expect-finding: php.plaintext-password-compare covers: strcmp / hash_equals
}
// Hardened: the stored value is a hash and the input is hashed / verified.
function loginHashEquals($row, $input) {
    return hash_equals($row['password'], crypt($input, $row['password']));
}
function loginHashEquals2($row, $input) {
    return hash_equals($row['password_hash'], hash('sha256', $input));
}
// Safe: an ordinary string compare on a non-password field.
function sortByName($a, $b) {
    return strcmp($a->name, $b->name);
}
