<?php
function configureOptions($resolver) {
    $resolver->setDefaults(['data_class' => 'Task', 'csrf_protection' => false]); // expect-finding: php.csrf-disabled covers: Symfony Form
}
// Hardened.
function configureOptionsSafe($resolver) {
    $resolver->setDefaults(['data_class' => 'Task', 'csrf_protection' => true]);
}
// Depth phase 2: Laravel VerifyCsrfToken exempting every URI.
class VerifyCsrfToken extends Middleware {
    protected $except = ['*']; // expect-finding: php.csrf-disabled covers: Laravel VerifyCsrfToken
}
function routes() {
    Route::post('/transfer', [TransferController::class, 'store'])->middleware('auth')->withoutMiddleware(VerifyCsrfToken::class); // expect-finding: php.csrf-disabled covers: Laravel VerifyCsrfToken
}
// Safe: a narrow exemption (a signed webhook); a different middleware removed.
class VerifyCsrfTokenSafe extends Middleware {
    protected $except = ['stripe/webhook'];
}
function routesSafe() {
    Route::post('/transfer', [TransferController::class, 'store'])->middleware('auth')->withoutMiddleware(ThrottleRequests::class);
}
