<?php
// scanx-fixture-ignore: *.csrf-missing (adjudicated in csrf-missing.php)
// Vulnerable: user-controlled data is concatenated into a SQL query string.
function sqlInjectionVulnerable($conn) {
    $id = $_GET['id'];
    $query = "SELECT * FROM users WHERE id = $id";
    mysqli_query($conn, $query); // expect-finding: php.sql-injection covers: mysqli
}

// Hardened: a prepared statement with a bound placeholder — the user value
// never becomes part of the query text itself.
function sqlInjectionSafe($conn) {
    $id = $_GET['id'];
    $stmt = mysqli_prepare($conn, "SELECT * FROM users WHERE id = ?");
    mysqli_stmt_bind_param($stmt, "i", $id);
    mysqli_stmt_execute($stmt);
}

// Vulnerable (object-oriented mysqli API): exercises the $DB->query($DATA)
// member-call sink specifically, not just the function-call form above.
function sqlInjectionObjectApiVulnerable($db) {
    $id = $_GET['id'];
    $query = "SELECT * FROM users WHERE id = $id";
    $db->query($query); // expect-finding: php.sql-injection
}

// Plan 7 Task 3: PDO exec, Laravel raw query builders.
function pdoExecVulnerable($pdo) {
    $pdo->exec("DELETE FROM users WHERE id = " . $_GET['id']); // expect-finding: php.sql-injection covers: PDO
}
function laravelRawVulnerable() {
    DB::raw("SELECT * FROM users WHERE id = " . $_GET['id']); // expect-finding: php.sql-injection covers: Laravel DB
}
function laravelSelectVulnerable() {
    DB::select("SELECT * FROM users WHERE id = " . $_GET['id']); // expect-finding: php.sql-injection
}
function laravelWhereRawVulnerable($query) {
    $query->whereRaw("id = " . $_GET['id']); // expect-finding: php.sql-injection
}
// Hardened: bound parameter.
function laravelSelectSafe() {
    DB::select("SELECT * FROM users WHERE id = ?", [$_GET['id']]);
}

// Phase 1 depth: Doctrine DBAL connection methods with a built SQL string.
function dbalExecuteQuery($conn) {
    return $conn->executeQuery("SELECT * FROM users WHERE name = '" . $_GET['name'] . "'"); // expect-finding: php.sql-injection covers: Doctrine DBAL
}
function dbalExecuteStatement($conn) {
    return $conn->executeStatement("DELETE FROM users WHERE id = " . $_POST['id']); // expect-finding: php.sql-injection covers: Doctrine DBAL
}
function dbalFetchAllAssociative($conn) {
    return $conn->fetchAllAssociative("SELECT * FROM orders WHERE status = '" . $_GET['status'] . "'"); // expect-finding: php.sql-injection covers: Doctrine DBAL
}
function dbalFetchOne($conn) {
    return $conn->fetchOne("SELECT COUNT(*) FROM users WHERE role = '" . $_GET['role'] . "'"); // expect-finding: php.sql-injection covers: Doctrine DBAL
}
// Hardened: positional parameters bound separately.
function dbalExecuteQuerySafe($conn) {
    return $conn->executeQuery("SELECT * FROM users WHERE name = ?", [$_GET['name']]);
}
function dbalFetchSafe($conn) {
    return $conn->fetchAllAssociative("SELECT * FROM orders WHERE status = ?", [$_GET['status']]);
}

// Phase 1 depth: Doctrine ORM DQL, native SQL and QueryBuilder expressions.
function ormDql($em) {
    return $em->createQuery("SELECT u FROM User u WHERE u.name = '" . $_GET['name'] . "'")->getResult(); // expect-finding: php.sql-injection covers: Doctrine ORM
}
function ormNative($em, $rsm) {
    return $em->createNativeQuery("SELECT * FROM users WHERE name = '" . $_GET['name'] . "'", $rsm)->getResult(); // expect-finding: php.sql-injection covers: Doctrine ORM
}
function ormQueryBuilderChain($em) {
    return $em->createQueryBuilder()->select('u')->from('User', 'u')->where("u.name = '" . $_GET['name'] . "'")->getQuery()->getResult(); // expect-finding: php.sql-injection covers: Doctrine ORM
}
function ormQueryBuilderAnd($qb) {
    $qb->andWhere('u.role = ' . $_GET['role']); // expect-finding: php.sql-injection covers: Doctrine ORM
}
// Hardened: named parameters; an Eloquent where() binds its value.
function ormDqlSafe($em) {
    return $em->createQuery('SELECT u FROM User u WHERE u.name = :name')->setParameter('name', $_GET['name'])->getResult();
}
function ormQueryBuilderSafe($qb) {
    $qb->where('u.name = :name')->setParameter('name', $_GET['name']);
}
function eloquentWhereSafe($query) {
    return $query->where('name', $_GET['name'])->get();
}

// Phase 1 depth: pgsql.
function pgQueryVulnerable($conn) {
    return pg_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']); // expect-finding: php.sql-injection covers: pgsql
}
function pgQueryDefaultConnection() {
    return pg_query("SELECT * FROM users WHERE id = " . $_GET['id']); // expect-finding: php.sql-injection covers: pgsql
}
function pgSendQueryVulnerable($conn) {
    return pg_send_query($conn, "DELETE FROM sessions WHERE token = '" . $_COOKIE['t'] . "'"); // expect-finding: php.sql-injection covers: pgsql
}
function pgQuerySafe($conn) {
    return pg_query_params($conn, 'SELECT * FROM users WHERE id = $1', [$_GET['id']]);
}
function pgQueryConstant($conn) {
    return pg_query($conn, "SELECT * FROM users");
}
// An Eloquent / Laravel query where() with an array binds its values (not a Doctrine QueryBuilder).
function eloquentWhereArraySafe($query) {
    return $query->where(['name' => $_GET['name']])->get();
}
