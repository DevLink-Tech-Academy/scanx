<?php
function parseSimple() {
    return simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT); // expect-finding: php.xxe expect-finding: php.xxe-enabled covers: SimpleXML
}
function parseDom($dom) {
    $dom->loadXML($_POST['xml'], LIBXML_NOENT); // expect-finding: php.xxe expect-finding: php.xxe-enabled covers: DOMDocument
}
// Hardened: default flags (external entities not substituted).
function parseDefault() {
    return simplexml_load_string($_POST['xml']);
}
