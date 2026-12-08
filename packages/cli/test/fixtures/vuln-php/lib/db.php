<?php
// lib/db.php
function findById($id) {
    $q = "SELECT * FROM users WHERE id = '" . $id . "'";
    mysqli_query($GLOBALS['conn'], $q); // seeded: php.sql-injection (via caller)
}
