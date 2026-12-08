<?php
$dbPassword = 'hunter2hunter2'; // expect-finding: php.hardcoded-credential covers: variables / define
define('API_KEY', 'ak_live_12345678'); // expect-finding: php.hardcoded-credential
$config = ['user' => 'app', 'password' => 'Sup3rS3cret!']; // expect-finding: php.hardcoded-credential covers: config arrays
function setup($mailer) {
    $mailer->Password = 'Sup3rS3cret!'; // expect-finding: php.hardcoded-credential covers: PHPMailer
}
// Hardened.
$apiKey = getenv('API_KEY');
$passwordField = 'password';

// Phase 4 depth: a literal database password passed to the connection constructor.
function connect($dsn, $host, $user) {
    $pdo = new PDO($dsn, 'app', 'Sup3rS3cret!'); // expect-finding: php.hardcoded-credential covers: PDO constructor
    $my = mysqli_connect($host, $user, 'db-pass-2024'); // expect-finding: php.hardcoded-credential covers: PDO constructor
    $m2 = new mysqli($host, $user, 'db-pass-2024', 'shop'); // expect-finding: php.hardcoded-credential covers: PDO constructor
    $p2 = new \PDO($dsn, $user, 'Sup3rS3cret!'); // expect-finding: php.hardcoded-credential covers: PDO constructor
    $m3 = new \mysqli($host, $user, 'db-pass-2024'); // expect-finding: php.hardcoded-credential covers: PDO constructor
    return [$pdo, $my, $m2, $p2, $m3];
}
// Hardened: password from the environment, or none (local socket / sqlite).
function connectSafe($dsn, $host, $user) {
    $pdo = new PDO($dsn, $user, getenv('DB_PASSWORD'));
    $lite = new PDO('sqlite:/var/db/app.sqlite');
    $dev = mysqli_connect($host, 'root', '');
    $ph = new PDO($dsn, $user, 'password');
    return [$pdo, $lite, $dev, $ph];
}
// Safe: documentation placeholders, not real passwords.
function connectPlaceholder($dsn, $host) {
    $a = new PDO($dsn, 'root', 'changeme');
    $b = new PDO($dsn, 'root', 'your_password');
    $c = new \PDO($dsn, 'root', '<db-password>');
    $d = mysqli_connect($host, 'root', 'xxxxxx');
    return [$a, $b, $c, $d];
}
// Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
// placeholder shape, plus "not supplied / provided / set") are not credentials.
$defaultApiKey = 'notsupplied';
$smtpPassword = 'not_provided';
define('API_TOKEN', 'NOT_SET');
$adminPassword = 'changeme';
$settings = ['stripe_api_key' => 'your_api_key', 'app_secret' => '<secret>'];
$vaultToken = '${TOKEN}';
$jwtSecret = 'xxxxxxxx';
$sessionSecret = 'example-session-secret';
$ldapPassword = '%LDAP_PASSWORD%';
// A real value that merely starts with a placeholder word still counts.
$backupPassword = 'notsupplied42!'; // expect-finding: php.hardcoded-credential
