<?php
function dispatch() {
    return call_user_func($_GET['fn']); // expect-finding: php.unsafe-reflection covers: call_user_func
}
function dispatchArgs() {
    return call_user_func_array($_GET['fn'], [1]); // expect-finding: php.unsafe-reflection
}
// Hardened: constant callable.
function fixed() {
    return call_user_func('strtolower', 'X');
}
// Phase 3: Reflection API with a request-chosen name.
function reflectClass($request) {
    $rc = new ReflectionClass($request->input('type')); // expect-finding: php.unsafe-reflection covers: ReflectionClass
    return $rc->newInstance();
}
function reflectMethod($svc) {
    $m = new ReflectionMethod($svc, $_GET['action']); // expect-finding: php.unsafe-reflection covers: ReflectionClass
    return $m->invoke($svc);
}
function reflectSafe($svc) {
    $rc = new ReflectionClass(Report::class);
    $m = new ReflectionMethod($svc, 'render');
    return $m->invoke($rc->newInstance());
}
// Phase 3: dynamic new, variable functions and variable methods.
function dynamicNew() {
    $class = $_GET['class'];
    return new $class(); // expect-finding: php.unsafe-reflection covers: dynamic new / variable functions
}
function variableFunction() {
    $fn = $_POST['fn'];
    return $fn($_POST['arg']); // expect-finding: php.unsafe-reflection covers: dynamic new / variable functions
}
function variableMethod($svc) {
    $method = $_GET['m'];
    return $svc->$method(); // expect-finding: php.unsafe-reflection covers: dynamic new / variable functions
}
// Safe: server-chosen class / callable, request data only as arguments,
// and a named function that shares a tainted variable's name.
function dynamicSafe($svc) {
    $class = Report::class;
    $report = new $class($_GET['title']);
    $fn = 'strtolower';
    $trim = $_GET['t'];
    $method = 'render';
    $svc->$method($_GET['x']);
    $svc->render($_GET['x']);
    return $fn($_GET['x']) . trim($trim) . new Report($_GET['title']);
}
// Fix pass: a strict in_array allow-list on the same name guards the variable call.
function allowListed($svc) {
    $action = $_GET['action'];
    if (in_array($action, ['a', 'b'], true)) {
        $svc->$action();
    }
    $fn = $_GET['fn'];
    if (!in_array($fn, ['strtoupper', 'strtolower'], true)) { return null; }
    return $fn($_GET['x']);
}
// A limit, not adjudicated: a dispatch-map lookup ($formatters[$format] ?? ...) still reports.
