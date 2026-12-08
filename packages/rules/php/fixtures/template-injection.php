<?php
function twigUser($twig) {
    return $twig->createTemplate($_GET['tpl']); // expect-finding: php.template-injection covers: Twig
}
// Hardened: a template name from the application.
function twigNamed($twig) {
    return $twig->render('profile.html.twig', ['name' => $_GET['name']]);
}
// Depth: Smarty string resource from the request.
function smartyUser($smarty) {
    return $smarty->fetch('string:' . $_GET['tpl']); // expect-finding: php.template-injection covers: Smarty
}
function smartyNamed($smarty) {
    return $smarty->fetch('profile.tpl');
}
// Phase 1 depth: Laravel Blade string templates.
function bladeUser($request) {
    return Blade::render($request->input('tpl'), ['user' => 'x']); // expect-finding: php.template-injection covers: Laravel Blade
}
function bladeCompile($request) {
    return Blade::compileString('<p>' . $request->input('body') . '</p>'); // expect-finding: php.template-injection covers: Laravel Blade
}
// Hardened: constant template text, user data passed as a variable.
function bladeData($request) {
    return Blade::render('Hello, {{ $name }}', ['name' => $request->input('name')]);
}
