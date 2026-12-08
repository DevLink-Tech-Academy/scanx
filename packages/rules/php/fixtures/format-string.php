<?php
function fmt() {
    return sprintf($_GET['f'], 'x'); // expect-finding: php.format-string covers: sprintf
}
// Hardened: constant format.
function fmtSafe() {
    return sprintf('%s', $_GET['f']);
}
