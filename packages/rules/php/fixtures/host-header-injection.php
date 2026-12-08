<?php
function reset() {
    $link = "https://" . $_SERVER['HTTP_HOST'] . "/reset?t=abc";
    mail("u@example.com", "Reset", "Click " . $link); // expect-finding: php.host-header-injection covers: mail()
}
// Hardened: configured base URL.
function resetSafe($base) {
    mail("u@example.com", "Reset", "Click " . $base . "/reset");
}
// Depth phase 2: PHPMailer.
function phpMailerReset($mail) {
    $link = "https://" . $_SERVER['HTTP_HOST'] . "/reset?t=abc";
    $mail->Body = "Click <a href='" . $link . "'>here</a>"; // expect-finding: php.host-header-injection covers: PHPMailer
    $mail->msgHTML("Reset: " . $link); // expect-finding: php.host-header-injection covers: PHPMailer
    $mail->send();
}
function phpMailerSafe($mail, $base) {
    $mail->Body = "Click " . $base . "/reset";
    $mail->msgHTML("Reset: " . $base . "/reset");
}
// Safe: an ordinary object's Body / AltBody property is not a PHPMailer body.
function orderBodySafe($order, $page) {
    $order->Body = $_SERVER['HTTP_HOST'];
    $page->AltBody = $_SERVER['HTTP_HOST'];
}
// Depth phase 2: Symfony Mailer.
function symfonyMailerReset($mailer, $request) {
    $link = $request->getSchemeAndHttpHost() . '/reset?t=abc';
    $email = (new Email())->to('u@example.com')->html('<a href="' . $link . '">Reset</a>'); // expect-finding: php.host-header-injection covers: Symfony Mailer
    $mailer->send($email);
}
function symfonyMailerText($mailer, $request, $email) {
    $email->text('Reset: https://' . $request->getHost() . '/reset'); // expect-finding: php.host-header-injection covers: Symfony Mailer
    $mailer->send($email);
}
// Safe: configured base URL; an ordinary receiver of html().
function symfonyMailerSafe($mailer, $request, $crawler, $base) {
    $email = (new Email())->to('u@example.com')->html('<a href="' . $base . '/reset">Reset</a>');
    $crawler->html('https://' . $request->getHost() . '/x');
    $mailer->send($email);
}
// Depth phase 2: Laravel Mail.
function laravelMailReset($request, $user) {
    $link = 'https://' . $request->getHost() . '/reset?t=abc';
    Mail::to($user)->send(new ResetPasswordMail($link)); // expect-finding: php.host-header-injection covers: Laravel Mail
}
function laravelMailRaw($user) {
    Mail::raw('Reset: https://' . $_SERVER['HTTP_HOST'] . '/reset', function ($m) use ($user) { $m->to($user); }); // expect-finding: php.host-header-injection covers: Laravel Mail
}
function laravelMailSafe($user) {
    Mail::to($user)->send(new ResetPasswordMail(config('app.url') . '/reset'));
    Mail::raw('Reset: ' . config('app.url') . '/reset', function ($m) use ($user) { $m->to($user); });
}
