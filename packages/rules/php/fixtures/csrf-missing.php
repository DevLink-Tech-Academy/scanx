<?php
// scanx-fixture-ignore: *.sql-injection, *.weak-hash-md5, *.sql-injection-stored, *.route-missing-authz, *.idor-candidate (adjudicates only csrf-missing)
// Plain PHP: a request-driven database write with no anti-CSRF token check.
if (isset($_GET['Change'])) {
    $pass = md5($_GET['password_new']);
    $insert = "UPDATE users SET password = '$pass' WHERE user = 'admin'"; // expect-finding: php.csrf-missing covers: mysqli
    mysqli_query($conn, $insert);
}

function comment($db) {
    $db->exec("INSERT INTO comments (body) VALUES ('" . addslashes($_POST['body']) . "')"); // expect-finding: php.csrf-missing covers: PDO
}

// A read is not a state change.
function lookup($db) {
    $q = "SELECT * FROM users WHERE id = " . intval($_GET['id']);
    mysqli_query($db, $q);
}

// Depth phase 2: a Slim (PSR-7) POST handler writing from the parsed body, and no
// Slim\Csrf\Guard in the project (csrf-missing-slim-guard.php is the guarded twin).
$app->post('/transfer', function ($request, $response) use ($db) {
    $data = $request->getParsedBody();
    $db->exec("UPDATE accounts SET owner = '" . addslashes($data['to']) . "'"); // expect-finding: php.csrf-missing covers: Slim routes
    return $response;
});
// A Slim handler that only reads is not a state change.
$app->post('/search', function ($request, $response) use ($db) {
    $data = $request->getParsedBody();
    $db->query("SELECT * FROM accounts WHERE owner = '" . addslashes($data['q']) . "'");
    return $response;
});
