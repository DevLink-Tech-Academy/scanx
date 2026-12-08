<?php
// scanx-fixture-ignore: *.sql-injection, *.route-missing-authz, *.idor-candidate (adjudicates only csrf-missing)
// Hardened (final review M5): Slim's CSRF Guard imported by its namespace and installed
// app-wide under the short name, so the state-changing POST handler below is protected.
use Slim\Csrf\Guard;

$app->add(new Guard($app->getResponseFactory()));

$app->post('/transfer', function ($request, $response) use ($db) {
    $data = $request->getParsedBody();
    $db->exec("UPDATE accounts SET owner = '" . addslashes($data['to']) . "'");
    return $response;
});
