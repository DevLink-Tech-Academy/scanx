<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
function vulnerable($conn) {
    $res = mysqli_query($conn, "SELECT name FROM users WHERE id = 1");
    $row = mysqli_fetch_assoc($res);
    mysqli_query($conn, "DELETE FROM audit WHERE name = '" . $row['name'] . "'"); // expect-finding: php.sql-injection-stored covers: mysqli
}

// Hardened: bound as a parameter.
function safe($pdo) {
    $row = $pdo->query("SELECT name FROM users WHERE id = 1")->fetch();
    $stmt = $pdo->prepare("DELETE FROM audit WHERE name = ?");
    $stmt->execute([$row['name']]);
}

// Depth: a PDO row and an Eloquent model read back into SQL.
function vulnerablePdo($pdo) {
    $row = $pdo->query("SELECT name FROM users WHERE id = 1")->fetch();
    $pdo->exec("DELETE FROM audit WHERE name = '" . $row['name'] . "'"); // expect-finding: php.sql-injection-stored covers: PDO
}
function vulnerableEloquent() {
    $user = User::find(1);
    DB::statement("DELETE FROM audit WHERE name = '" . $user->name . "'"); // expect-finding: php.sql-injection-stored covers: Laravel Eloquent
}
function safeEloquent() {
    $user = User::find(1);
    DB::statement("DELETE FROM audit WHERE name = ?", [$user->name]);
}

// Phase 1 depth: Doctrine DBAL rows read back into SQL.
function vulnerableDbal($conn) {
    $row = $conn->fetchAssociative("SELECT name FROM users WHERE id = 1");
    $conn->executeStatement("DELETE FROM audit WHERE name = '" . $row['name'] . "'"); // expect-finding: php.sql-injection-stored covers: Doctrine DBAL
}
function vulnerableDbalAll($conn) {
    $rows = $conn->fetchAllAssociative("SELECT name FROM users");
    $conn->executeQuery("SELECT * FROM audit WHERE name = '" . $rows[0]['name'] . "'"); // expect-finding: php.sql-injection-stored covers: Doctrine DBAL
}
// Hardened: the stored value is bound as a parameter.
function safeDbal($conn) {
    $row = $conn->fetchAssociative("SELECT name FROM users WHERE id = 1");
    $conn->executeStatement("DELETE FROM audit WHERE name = ?", [$row['name']]);
}
