<?php
// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
Route::post('/transfer', [TransferController::class, 'store']); // expect-finding: php.route-missing-authz covers: Laravel routes
Route::post('/account/delete', [AccountController::class, 'destroy'])->middleware('auth');
Route::post('/login', [LoginController::class, 'login']);
// Depth phase 5: Slim routes. A route middleware (->add) or a group's middleware guards it.
$app->post('/orders', function ($request, $response) { return $response; }); // expect-finding: php.route-missing-authz covers: Slim routes
$app->post('/orders/{id}/cancel', CancelOrderAction::class)->add(new AuthMiddleware());
$app->delete('/orders/{id}', DeleteOrderAction::class)->add(JwtAuthentication::class);
$app->group('/api', function () use ($app) {
    $app->put('/orders/{id}', UpdateOrderAction::class);
})->add($authMiddleware);
// Final review I1: ->add() installs whatever it is given — a CORS / body-parser / global
// content-length middleware is not authentication.
$app->post('/invoices', InvoiceAction::class)->add(new CorsMiddleware()); // expect-finding: php.route-missing-authz
$app->group('/v2', function () use ($app) {
    $app->put('/invoices/{id}', UpdateInvoiceAction::class); // expect-finding: php.route-missing-authz
})->add(new JsonBodyParserMiddleware());
$app->add(new Slim\Middleware\ContentLengthMiddleware());
$app->post('/refunds', RefundAction::class); // expect-finding: php.route-missing-authz
$app->post('/payouts', PayoutAction::class)->add($authMiddleware);
// Not routes: HTTP clients (Guzzle) posting to a path.
$client->post('/orders', ['json' => ['id' => 1]]);
$guzzle->delete('/orders/1', []);
// Depth phase 5: Symfony #[Route] controller actions.
class OrderController extends AbstractController
{
    #[Route('/orders/export', methods: ['POST'])] // expect-finding: php.route-missing-authz covers: Symfony routes
    public function export(Request $request): Response { return new Response(); }

    #[Route('/orders/import', methods: ['POST'])]
    #[IsGranted('ROLE_ADMIN')]
    public function import(Request $request): Response { return new Response(); }

    #[Route('/orders/purge', name: 'purge', methods: ['DELETE'])]
    public function purge(): Response
    {
        $this->denyAccessUnlessGranted('ROLE_ADMIN');
        return new Response();
    }

    #[Route('/orders/list', methods: ['GET'])]
    public function list(): Response { return new Response(); }

    public function helper(): void {}
}
#[IsGranted('ROLE_USER')]
class GuardedOrderController extends AbstractController
{
    #[Route('/orders/archive', methods: ['POST'])]
    public function archive(): Response { return new Response(); }
}
