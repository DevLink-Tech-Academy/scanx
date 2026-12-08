<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration (adjudicates only entity-exposure)
Route::get('/users', function () { // expect-finding: php.entity-exposure covers: Laravel Eloquent
    return User::all();
})->middleware('auth');
// Hardened: an API resource selects the fields.
Route::get('/users/summary', function () {
    return UserResource::collection(User::all());
})->middleware('auth');
