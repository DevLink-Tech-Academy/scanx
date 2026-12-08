<?php
function lookup($xpath) {
    return $xpath->query("//user[name='" . $_GET['n'] . "']"); // expect-finding: php.xpath-injection covers: DOMXPath
}
// An xPDO (MODX ORM) handle is SQL, not XPath: the receiver name only STARTS with xp.
function orm($xpdo) {
    return $xpdo->query("SELECT * FROM t WHERE id=" . $_GET['id']); // expect-finding: php.sql-injection
}
// Hardened: constant expression.
function fixed($xpath) {
    return $xpath->query("//user");
}
// Phase 1 depth: SimpleXMLElement::xpath.
function sxLookup($sxe) {
    return $sxe->xpath("//user[name='" . $_GET['n'] . "']"); // expect-finding: php.xpath-injection covers: SimpleXML xpath
}
// Hardened: constant expression.
function sxFixed($sxe) {
    return $sxe->xpath("//user[@active='1']");
}
