<?php
use Symfony\Component\Yaml\Yaml;
function load() {
    return Yaml::parse($_POST['yaml'], Yaml::PARSE_OBJECT); // expect-finding: php.unsafe-yaml-load covers: Symfony Yaml
}
// Hardened: default flags; PARSE_OBJECT_FOR_MAP builds stdClass only.
function loadSafe() {
    return Yaml::parse($_POST['yaml'], Yaml::PARSE_OBJECT_FOR_MAP);
}
// The raw request body, as YAML APIs usually receive it (phase 0 review I1).
function loadBody() {
    return Yaml::parse(file_get_contents('php://input'), Yaml::PARSE_OBJECT); // expect-finding: php.unsafe-yaml-load
}
function loadSymfony($request) {
    return Yaml::parse($request->getContent(), Yaml::PARSE_OBJECT); // expect-finding: php.unsafe-yaml-load
}
// A local config file is not attacker input (Plan 14 review minor).
function loadConfig() {
    return Yaml::parse(file_get_contents('config.yml'), Yaml::PARSE_OBJECT);
}
// Depth: ext-yaml with tag callbacks.
function loadExt() {
    return yaml_parse($_POST['yaml'], 0, $n, ['!php/object' => 'buildObject']); // expect-finding: php.unsafe-yaml-load covers: ext-yaml
}
function loadExtSafe() {
    return yaml_parse($_POST['yaml']);
}
