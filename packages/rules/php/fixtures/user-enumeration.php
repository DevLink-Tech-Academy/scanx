<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
Route::post('/login', function ($request) { // expect-finding: php.user-enumeration covers: Laravel routes
    return $request->user ? 'Wrong password' : 'Unknown user';
});
Route::post('/signin', function ($request) {
    return 'Invalid email or password';
});
// Depth phase 5: Symfony #[Route] reset action.
class ResetPasswordController extends AbstractController
{
    #[Route('/reset-password', methods: ['POST'])] // expect-finding: php.user-enumeration covers: Symfony routes
    public function request(Request $request): Response
    {
        return $this->json(['error' => 'No account with that email']);
    }

    #[Route('/forgot-password', methods: ['POST'])]
    public function forgot(Request $request): Response
    {
        return $this->json(['message' => 'If the address exists, a link was sent']);
    }
}
