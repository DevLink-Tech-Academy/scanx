<?php
function twig($loader) {
    return new \Twig\Environment($loader, ['cache' => false, 'autoescape' => false]); // expect-finding: php.autoescape-disabled covers: Twig
}
// Hardened.
function twigSafe($loader) {
    return new \Twig\Environment($loader, ['autoescape' => 'html']);
}
