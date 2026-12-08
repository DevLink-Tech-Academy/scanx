<?php
function user($client) {
    return $client->runRawQuery('{ user(name: "' . $_GET['name'] . '") { id } }'); // expect-finding: php.graphql-injection covers: php-graphql-client
}
// Hardened: constant document, variables separate.
function userSafe($client) {
    return $client->runRawQuery('query($n: String) { user(name: $n) { id } }', false, ['n' => $_GET['name']]);
}
// Phase 1 depth: webonyx/graphql-php.
function webonyxUser($schema) {
    return GraphQL::executeQuery($schema, '{ user(name: "' . $_GET['name'] . '") { id } }'); // expect-finding: php.graphql-injection covers: webonyx/graphql-php
}
// Hardened: constant document, variables separate.
function webonyxUserSafe($schema) {
    return GraphQL::executeQuery($schema, 'query($n: String) { user(name: $n) { id } }', null, null, ['n' => $_GET['name']]);
}
