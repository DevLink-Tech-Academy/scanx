<?php
function reflect() {
    echo "<h1>" . $_GET['name'] . "</h1>"; // expect-finding: php.xss covers: echo
}
// Plan 7 Task 5 gap closed in depth phase 2: `print $DATA` (print_intrinsic) does not
// compile as an expression pattern, but the statement form `print $DATA;` does.
function reflectPrint() {
    print $_POST['bio']; // expect-finding: php.xss covers: print
}
function reflectPrintf() {
    printf($_GET['fmt']); // expect-finding: php.xss covers: printf
}
// Hardened: escaped.
function escaped() {
    echo "<h1>" . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</h1>";
}
// Depth phase 2 safe variants: print of escaped / constant data.
function printSafe() {
    print htmlspecialchars($_POST['bio'], ENT_QUOTES);
    print "<p>static</p>";
}
// Depth phase 2: Laravel response($html) (text/html by default).
function laravelResponse($request) {
    return response('<p>' . $request->input('bio') . '</p>'); // expect-finding: php.xss covers: Laravel response()
}
// Safe: escaped with e(), an array (serialized as JSON), a constant, an ordinary receiver.
function laravelResponseSafe($request) {
    $a = response(e($request->input('bio')));
    $b = response(['bio' => $request->input('bio')]);
    $c = response('<p>ok</p>');
    return $this->response($request->input('bio'));
}
// Depth phase 2: Symfony HttpFoundation Response.
function symfonyResponse($request) {
    return new Response('<p>' . $request->get('name') . '</p>'); // expect-finding: php.xss covers: Symfony Response
}
function symfonySetContent($request, $response) {
    $response->setContent($request->get('name')); // expect-finding: php.xss covers: Symfony Response
    return $response;
}
// Safe: escaped content, constant content, an ordinary receiver of setContent.
function symfonyResponseSafe($request, $response, $doc) {
    $response->setContent(htmlspecialchars($request->get('name'), ENT_QUOTES));
    $doc->setContent($request->get('name'));
    return new Response('<p>ok</p>');
}
// Safe: JSON bodies — json_encode'd content, an explicit JSON Content-Type, and an
// array held in a variable (Laravel serializes it as JSON).
function jsonResponsesSafe($request, $serializer) {
    $data = ['name' => $_GET['name']];
    $a = new Response(json_encode($data), 200, ['Content-Type' => 'application/json']);
    $b = new Response($serializer->serialize($request->get('item'), 'json'), 200, ['Content-Type' => 'application/json']);
    $payload = ['name' => $_GET['name']];
    return response($payload, 200);
}
// A string body held in an html-named variable is still HTML.
function laravelResponseVar($request) {
    $html = '<p>' . $request->input('bio') . '</p>';
    return response($html, 200); // expect-finding: php.xss
}
