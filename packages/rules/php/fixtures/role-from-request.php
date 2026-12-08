<?php
function promote($user) {
    $user->role = $_POST['role']; // expect-finding: php.role-from-request covers: model property
}
// Hardened.
function promoteSafe($user) {
    $user->role = 'member';
    $user->nickname = $_POST['nick'];
}
// Depth: an Eloquent attribute array.
function register() {
    return User::create(['name' => 'n', 'role' => $_POST['role']]); // expect-finding: php.role-from-request covers: attribute array
}
function registerSafe() {
    return User::create(['name' => $_POST['name'], 'role' => 'member']);
}
