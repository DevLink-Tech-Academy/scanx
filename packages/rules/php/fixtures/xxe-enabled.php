<?php
function legacy() {
    libxml_disable_entity_loader(false); // expect-finding: php.xxe-enabled covers: libxml_disable_entity_loader
}
function parse($xml) {
    $dom = new DOMDocument();
    $dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD); // expect-finding: php.xxe-enabled
    return $dom;
}
// Hardened.
function parseSafe($xml) {
    $dom = new DOMDocument();
    $dom->loadXML($xml, LIBXML_NONET);
    return $dom;
}
// Phase 3: XMLReader with entity substitution / external DTD loading turned on.
function readerSubst($xml) {
    $reader = new XMLReader();
    $reader->XML($xml);
    $reader->setParserProperty(XMLReader::SUBST_ENTITIES, true); // expect-finding: php.xxe-enabled covers: XMLReader
    return $reader;
}
function readerDtd($path) {
    $r = XMLReader::open($path);
    $r->setParserProperty(XMLReader::LOADDTD, true); // expect-finding: php.xxe-enabled covers: XMLReader
    return $r;
}
function readerOpenNoent($path) {
    return XMLReader::open($path, null, LIBXML_NOENT); // expect-finding: php.xxe-enabled covers: XMLReader
}
// Hardened: the properties off, or only validation-free defaults.
function readerSafe($xml) {
    $reader = new XMLReader();
    $reader->XML($xml, null, LIBXML_NONET);
    $reader->setParserProperty(XMLReader::SUBST_ENTITIES, false);
    $reader->setParserProperty(XMLReader::DEFAULTATTRS, true);
    return $reader;
}
