import javax.servlet.http.*;

class ElInjection {
  void spel(@RequestParam("e") String expr, org.springframework.expression.ExpressionParser parser) {
    parser.parseExpression(expr).getValue(); // expect-finding: java.el-injection  covers: Spring SpEL
  }
  void ognl(@RequestParam("e") String expr) throws Exception {
    Ognl.getValue(expr, new Object()); // expect-finding: java.el-injection  covers: OGNL
  }
  void mvel(@RequestParam("e") String expr) {
    MVEL.eval(expr); // expect-finding: java.el-injection  covers: MVEL
  }
  // Hardened: constant expression.
  void fixed(org.springframework.expression.ExpressionParser parser) {
    parser.parseExpression("1 + 1").getValue();
  }
  // Depth: Jakarta / Unified EL.
  void jakartaEl(@RequestParam("e") String expr, javax.el.ExpressionFactory factory, javax.el.ELContext elContext) {
    factory.createValueExpression(elContext, expr, Object.class); // expect-finding: java.el-injection  covers: Jakarta EL
  }
  void jakartaElSafe(javax.el.ExpressionFactory factory, javax.el.ELContext elContext) {
    factory.createValueExpression(elContext, "#{user.name}", Object.class);
  }
}
