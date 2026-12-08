<?php
// pages/lookup.php — source here, sink in lib/db.php (cross-file)
function lookup() {
    $id = $_GET['id'];
    findById($id); // taint crosses into lib/db.php findById
}
