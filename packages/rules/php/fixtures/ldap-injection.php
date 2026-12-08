<?php
function find($conn) {
    ldap_search($conn, "ou=users", "(uid=" . $_GET['u'] . ")"); // expect-finding: php.ldap-injection covers: ext-ldap
}
// Hardened: escaped filter value.
function findSafe($conn) {
    ldap_search($conn, "ou=users", "(uid=" . ldap_escape($_GET['u'], "", LDAP_ESCAPE_FILTER) . ")");
}
// Phase 1 depth: Symfony Ldap component.
function symfonyFind($ldap) {
    return $ldap->query('ou=users,dc=example,dc=com', '(uid=' . $_GET['u'] . ')')->execute(); // expect-finding: php.ldap-injection covers: Symfony Ldap
}
// Hardened: the filter value is escaped by the component.
function symfonyFindSafe($ldap) {
    return $ldap->query('ou=users,dc=example,dc=com', '(uid=' . $ldap->escape($_GET['u'], '', LdapInterface::ESCAPE_FILTER) . ')')->execute();
}
