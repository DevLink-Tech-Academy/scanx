<?php
function claims($token, $key) {
    return JWT::decode($token, $key, ['HS256', 'none']); // expect-finding: php.jwt-unverified covers: firebase/php-jwt
}
// Hardened.
function claimsSafe($token, $key) {
    return JWT::decode($token, $key, ['HS256']);
}
// Phase 4 depth: lcobucci/jwt token parsed but never validated.
function lcobucciUnverified($config, $jwt) {
    $token = $config->parser()->parse($jwt); // expect-finding: php.jwt-unverified covers: lcobucci/jwt
    return $token->claims()->get('uid');
}
function lcobucciParserUnverified($jwt) {
    $token = (new Parser(new JoseEncoder()))->parse($jwt); // expect-finding: php.jwt-unverified covers: lcobucci/jwt
    return $token->claims()->get('uid');
}
// Hardened: the parsed token is validated against constraints.
function lcobucciVerified($config, $jwt) {
    $token = $config->parser()->parse($jwt);
    $config->validator()->assert($token, ...$config->validationConstraints());
    return $token->claims()->get('uid');
}
function lcobucciValidated($jwt, $validator, $constraint) {
    $token = (new Parser(new JoseEncoder()))->parse($jwt);
    if (!$validator->validate($token, $constraint)) {
        throw new RuntimeException('invalid token');
    }
    return $token;
}
// Safe: an unrelated parse() call.
function parseCsv($csvParser, $text) {
    return $csvParser->parse($text);
}
