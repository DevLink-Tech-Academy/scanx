<?php
function strip() {
    header_remove('X-Frame-Options'); // expect-finding: php.clickjacking-disabled covers: header_remove
}
function stripSymfony($response) {
    $response->headers->remove('X-Frame-Options'); // expect-finding: php.clickjacking-disabled covers: Symfony Response headers
}
// Hardened.
function stripServer() {
    header_remove('X-Powered-By');
}
