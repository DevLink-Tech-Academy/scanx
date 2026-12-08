<?php
// scanx-fixture-ignore: *.sql-injection, *.route-missing-authz, *.idor-candidate (adjudicates only csrf-missing)
// Hardened: the session token is compared before the write.
function transfer($db) {
    if (!hash_equals($_SESSION['token'], $_POST['token'])) die('bad token');
    $db->exec("UPDATE accounts SET owner = '" . addslashes($_POST['to']) . "'");
}
