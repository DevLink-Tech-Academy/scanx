<?php
// Shared source set (Plan 7 Task 2): each source feeds the same sql sink.
function fromCookie($conn) {
    mysqli_query($conn, "SELECT * FROM t WHERE s = " . $_COOKIE['sid']); // expect-finding: php.sql-injection
}
function fromHostHeader($conn) {
    mysqli_query($conn, "SELECT * FROM t WHERE h = " . $_SERVER['HTTP_HOST']); // expect-finding: php.sql-injection
}
function fromUploadName($conn) {
    mysqli_query($conn, "SELECT * FROM t WHERE f = " . $_FILES['doc']['name']); // expect-finding: php.sql-injection
}
function fromLaravelInput($conn, $request) {
    mysqli_query($conn, "SELECT * FROM t WHERE i = " . $request->input('id')); // expect-finding: php.sql-injection
}
function fromLaravelGet($conn, $request) {
    mysqli_query($conn, "SELECT * FROM t WHERE g = " . $request->get('id')); // expect-finding: php.sql-injection
}
function fromLaravelQuery($conn, $request) {
    mysqli_query($conn, "SELECT * FROM t WHERE q = " . $request->query('q')); // expect-finding: php.sql-injection
}
// Hardened: constant query.
function constant($conn) {
    mysqli_query($conn, "SELECT 1");
}
