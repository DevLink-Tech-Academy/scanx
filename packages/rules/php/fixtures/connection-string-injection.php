<?php
// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
$host = $_GET['host'];
$pdo = new PDO("mysql:host=" . $host . ";dbname=app", "u", "p"); // expect-finding: php.connection-string-injection covers: PDO
// Hardened: from the environment.
$safe = new PDO(getenv('DB_DSN'), "u", "p");
// Depth: mysqli and pgsql connections.
$link = mysqli_connect($_GET['db_host'], "u", "p"); // expect-finding: php.connection-string-injection covers: mysqli
$pg = pg_connect("host=" . $_GET['pg_host'] . " dbname=app"); // expect-finding: php.connection-string-injection covers: pgsql
$pgSafe = pg_connect(getenv('PG_DSN'));
// Phase 1 depth: MongoDB client / driver manager URIs.
$mongo = new MongoDB\Client("mongodb://" . $_GET['mongo_host'] . ":27017"); // expect-finding: php.connection-string-injection covers: MongoDB client
$mgr = new \MongoDB\Driver\Manager($_POST['mongo_uri']); // expect-finding: php.connection-string-injection covers: MongoDB client
$mongoSafe = new MongoDB\Client(getenv('MONGO_URI'));
// Phase 1 depth: Doctrine DBAL DriverManager parameters.
$dbal = DriverManager::getConnection(['url' => $_GET['dsn']]); // expect-finding: php.connection-string-injection covers: Doctrine DBAL
$dbalHost = DriverManager::getConnection(['driver' => 'pdo_mysql', 'host' => $_POST['db_host'], 'dbname' => 'app']); // expect-finding: php.connection-string-injection covers: Doctrine DBAL
$dbalSafe = DriverManager::getConnection(['url' => getenv('DATABASE_URL')]);
