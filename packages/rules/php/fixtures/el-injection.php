<?php
use Symfony\Component\ExpressionLanguage\ExpressionLanguage;
function evalExpr() {
    $expressionLanguage = new ExpressionLanguage();
    return $expressionLanguage->evaluate($_GET['e']); // expect-finding: php.el-injection covers: Symfony ExpressionLanguage
}
// Hardened: constant expression, user data as a variable.
function evalSafe() {
    $expressionLanguage = new ExpressionLanguage();
    return $expressionLanguage->evaluate('price * qty', ['qty' => (int) $_GET['q'], 'price' => 3]);
}
