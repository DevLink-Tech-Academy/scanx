<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
Route::post('/login', function ($request) { // expect-finding: php.session-fixation covers: $_SESSION
    $_SESSION['user'] = $request->input('user');
    return 1;
});
Route::post('/authenticate', function ($request) { // expect-finding: php.session-fixation covers: Laravel session
    $request->session()->put('user', $request->input('user'));
    return 1;
});
Route::post('/log-in', function ($request) {
    $request->session()->regenerate();
    $request->session()->put('user', $request->input('user'));
    return 1;
});
Route::post('/signin', function ($request) {
    session_regenerate_id(true);
    $_SESSION['user'] = $request->input('user');
    return 1;
});
// Depth phase 5: Symfony session writes at login.
class LoginController extends AbstractController
{
    #[Route('/login', methods: ['POST'])] // expect-finding: php.session-fixation covers: Symfony session
    public function login(Request $request, SessionInterface $session): Response
    {
        $session->set('user_id', $request->request->get('user'));
        return new Response();
    }

    #[Route('/sign-in', methods: ['POST'])]
    public function signIn(Request $request): Response
    {
        $request->getSession()->migrate(true);
        $request->getSession()->set('user_id', $request->request->get('user'));
        return new Response();
    }

    #[Route('/log-in', methods: ['POST'])]
    public function logIn(Request $request): Response
    {
        $request->headers->set('X-Login', '1');
        $cache->set('last_login', time());
        return new Response();
    }
}
