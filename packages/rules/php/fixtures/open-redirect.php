<?php
function next() {
    header("Location: " . $_GET['next']); // expect-finding: php.open-redirect covers: header Location
}
function laravel() {
    return redirect($_GET['next']); // expect-finding: php.open-redirect covers: Laravel redirect()
}
function laravelFacade() {
    return Redirect::to($_GET['next']); // expect-finding: php.open-redirect covers: Laravel Redirect facade
}
// Hardened: constant target.
function home() {
    header("Location: /home");
}
// Depth phase 2: Symfony RedirectResponse / AbstractController::redirect().
function symfonyRedirect($request) {
    return new RedirectResponse($request->get('next')); // expect-finding: php.open-redirect covers: Symfony RedirectResponse
}
function symfonyControllerRedirect($request) {
    return $this->redirect($request->get('next')); // expect-finding: php.open-redirect covers: Symfony RedirectResponse
}
// Safe: constant targets, and an ordinary receiver of a redirect() method.
function symfonyRedirectSafe($request, $flow) {
    $flow->redirect($request->get('next'));
    $r = new RedirectResponse('/home');
    return $this->redirect('/dashboard');
}
