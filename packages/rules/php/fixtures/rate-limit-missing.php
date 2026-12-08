<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
Route::post('/login', [LoginController::class, 'login']); // expect-finding: php.rate-limit-missing covers: Laravel routes
Route::post('/forgot-password', [PasswordController::class, 'email'])->middleware('throttle:5,1');
// Depth phase 5: Symfony #[Route] login actions.
class SecurityController extends AbstractController
{
    #[Route('/api/login', name: 'api_login', methods: ['POST'])] // expect-finding: php.rate-limit-missing covers: Symfony routes
    public function apiLogin(Request $request): Response { return new Response(); }

    #[Route('/api/reset-password', methods: ['POST'])]
    public function reset(Request $request, RateLimiterFactory $passwordResetLimiter): Response
    {
        $passwordResetLimiter->create($request->getClientIp())->consume(1);
        return new Response();
    }

    #[Route('/login', name: 'app_login')]
    public function login(AuthenticationUtils $utils): Response { return new Response(); }
}
