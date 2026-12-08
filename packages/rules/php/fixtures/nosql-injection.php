<?php
function login($collection) {
    return $collection->findOne(['user' => $_POST['user'], 'pass' => $_POST['pass']]); // expect-finding: php.nosql-injection covers: MongoDB PHP library
}
// Hardened: values cast to string cannot become operators.
function loginSafe($collection) {
    return $collection->findOne(['user' => strval($_POST['user'])]);
}
// Phase 1 depth: ext-mongodb driver query objects.
function driverLogin($manager) {
    $filter = ['user' => $_POST['user'], 'pass' => $_POST['pass']];
    $query = new MongoDB\Driver\Query($filter); // expect-finding: php.nosql-injection covers: ext-mongodb driver
    return $manager->executeQuery('app.users', $query); // expect-finding: php.nosql-injection covers: ext-mongodb driver
}
// Hardened: values cast to string.
function driverLoginSafe($manager) {
    $query = new MongoDB\Driver\Query(['user' => strval($_POST['user'])]);
    return $manager->executeQuery('app.users', $query);
}
// A Doctrine DBAL connection's executeQuery(sql, params) is not a MongoDB manager.
function dbalBound($conn) {
    return $conn->executeQuery('SELECT * FROM users WHERE id = ?', [$_GET['id']]);
}
// A Doctrine entity manager's DBAL connection is not a MongoDB manager.
class UserRepo {
    public function byId() {
        return $this->entityManager->getConnection()->executeQuery('SELECT * FROM users WHERE id = ?', [$_GET['id']]);
    }
    public function byIdEm($entityManager) {
        return $entityManager->executeQuery('app.users', $_GET['id']);
    }
}
// A driver manager in a variable named $mgr.
function driverMgr($mgr) {
    $query = new MongoDB\Driver\Query(['user' => $_POST['user']]); // expect-finding: php.nosql-injection
    return $mgr->executeQuery('app.users', $query); // expect-finding: php.nosql-injection
}
