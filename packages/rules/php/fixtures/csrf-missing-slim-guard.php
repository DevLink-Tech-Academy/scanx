<?php
// scanx-fixture-ignore: *.sql-injection, *.route-missing-authz, *.idor-candidate (adjudicates only csrf-missing)
// Hardened (depth phase 2): Slim's CSRF Guard middleware is installed app-wide, so the
// state-changing POST handler below is protected.
$app->add(new \Slim\Csrf\Guard($app->getResponseFactory()));

$app->post('/transfer', function ($request, $response) use ($db) {
    $data = $request->getParsedBody();
    $db->exec("UPDATE accounts SET owner = '" . addslashes($data['to']) . "'");
    return $response;
});
