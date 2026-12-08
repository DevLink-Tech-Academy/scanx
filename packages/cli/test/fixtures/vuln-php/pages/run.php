<?php
// pages/run.php — intra flow
function run() {
    $c = $_GET['c'];
    system($c); // seeded: php.cmd-injection
}
