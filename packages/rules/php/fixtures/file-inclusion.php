<?php
// Vulnerable: user-controlled path reaches include() unsanitized.
function fileInclusionVulnerable() {
    $page = $_GET['page'];
    include($page); // expect-finding: php.file-inclusion covers: include / require
}

// Hardened: the include target is chosen by a fixed switch over the user
// input, so only a hardcoded literal path ever reaches include() — no
// attacker-controlled value ever becomes the include() argument itself.
function fileInclusionSafe() {
    switch ($_GET['page']) {
        case 'about':
            include('about.php');
            break;
        default:
            include('home.php');
    }
}
