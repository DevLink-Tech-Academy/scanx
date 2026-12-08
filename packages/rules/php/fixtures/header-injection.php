<?php
function setIt() {
    header("X-Trace: " . $_GET['t']); // expect-finding: php.header-injection covers: header()
}
// Hardened: constant header.
function fixed() {
    header("X-Frame-Options: DENY");
}
// Phase 1 depth: Symfony Response headers.
function symfonyHeader($request) {
    $response = new Response();
    $response->headers->set('X-Trace', $request->get('t')); // expect-finding: php.header-injection covers: Symfony Response headers
    return $response;
}
function symfonyHeaderSafe() {
    $response = new Response();
    $response->headers->set('X-Frame-Options', 'DENY');
    return $response;
}
// Phase 1 depth: Laravel response()->header() / withHeaders().
function laravelHeader($request) {
    return response('ok')->header('X-Trace', $request->input('t')); // expect-finding: php.header-injection covers: Laravel response()->header()
}
function laravelWithHeaders($request) {
    return response()->json([])->withHeaders(['X-Trace' => $request->input('t')]); // expect-finding: php.header-injection covers: Laravel response()->header()
}
function laravelHeaderSafe() {
    return response('ok')->header('X-Frame-Options', 'DENY');
}
// Outgoing request headers (HTTP client) are not response headers.
function outgoingHeaders($request) {
    return Http::withHeaders(['X-Trace' => $request->input('t')])->get('https://api.example.com/status');
}
// A Request's HeaderBag is incoming data, not a response header.
function requestHeaderBag($request) {
    $request->headers->set('X-Forwarded-For', $request->get('ip'));
}
// Incoming request HeaderBags reached through a property or an event are not response headers.
class RequestListener {
    public function onRequest($event) {
        $event->getRequest()->headers->set('X-Forwarded-For', $_GET['ip']);
        $this->request->headers->set('X-Trace', $_GET['t']);
        $this->requestStack->getCurrentRequest()->headers->set('X-Trace', $_GET['t']);
    }
}
