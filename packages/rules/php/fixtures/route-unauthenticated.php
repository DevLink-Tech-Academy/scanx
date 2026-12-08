<?php
// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
Route::get('/admin/users', [AdminController::class, 'index']); // expect-finding: php.route-unauthenticated covers: Laravel routes
Route::get('/profile', [ProfileController::class, 'show'])->middleware('auth:sanctum');
Route::get('/items', [ItemController::class, 'index']);
// Depth phase 5: Slim routes.
$app->get('/admin/stats', function ($request, $response) { return $response; }); // expect-finding: php.route-unauthenticated covers: Slim routes
$app->get('/account', AccountAction::class)->add(new AuthMiddleware());
$app->get('/items/{id}', ItemAction::class);
// Final review I1: a CORS middleware (by variable) is not authentication.
$app->get('/admin/raw', RawAction::class)->add($cors); // expect-finding: php.route-unauthenticated
$app->get('/admin/audit', AuditAction::class)->add($authMiddleware);
// Not a route: an HTTP client GET.
$client->get('/admin/stats', ['query' => []]);
// Depth phase 5: Symfony #[Route] actions (a class-level #[Route] is the prefix).
#[Route('/admin')]
class AdminDashboardController extends AbstractController
{
    #[Route('/dashboard', name: 'admin_dashboard')] // expect-finding: php.route-unauthenticated covers: Symfony routes
    public function dashboard(): Response { return new Response(); }

    #[Route('/reports')]
    #[IsGranted('ROLE_ADMIN')]
    public function reports(): Response { return new Response(); }

    #[Route('/settings')]
    public function settings(): Response
    {
        $this->denyAccessUnlessGranted('ROLE_ADMIN');
        return new Response();
    }
}
class CatalogController extends AbstractController
{
    #[Route('/catalog')]
    public function index(): Response { return new Response(); }
}
