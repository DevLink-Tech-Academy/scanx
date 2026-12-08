<?php
// scanx-fixture-ignore: *.sql-injection, *.route-missing-authz, *.idor-candidate (adjudicates only csrf-missing)
// Final review M5: an application class that happens to be named Guard is not Slim's
// CSRF middleware, so it does not silence csrf-missing project-wide.
use App\Auth\Guard;

$guard = new Guard($session);

$app->post('/transfer', function ($request, $response) use ($db) {
    $data = $request->getParsedBody();
    $db->exec("UPDATE accounts SET owner = '" . addslashes($data['to']) . "'"); // expect-finding: php.csrf-missing
    return $response;
});
