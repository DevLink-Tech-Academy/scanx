namespace Fixtures
{
    public class DynLinq
    {
        public IQueryable<User> Search(IQueryable<User> users)
        {
            string filter = Request.QueryString["filter"];
            return DynamicQueryableExtensions.Where(users, filter); // expect-finding: cs.el-injection covers: System.Linq.Dynamic.Core
        }

        public LambdaExpression Parse()
        {
            string expr = Request.QueryString["e"];
            return DynamicExpressionParser.ParseLambda(typeof(User), typeof(bool), expr); // expect-finding: cs.el-injection covers: System.Linq.Dynamic.Core
        }

        // The generic overload (Plan 14 review minor).
        public Expression<Func<User, bool>> ParseGeneric(ParsingConfig config)
        {
            string expr = Request.QueryString["e"];
            return DynamicExpressionParser.ParseLambda<User, bool>(config, true, expr); // expect-finding: cs.el-injection
        }

        // The single-type-argument generic overload (phase 0 review M9).
        public LambdaExpression ParseResult(ParsingConfig config)
        {
            string expr = Request.QueryString["e"];
            return DynamicExpressionParser.ParseLambda<bool>(config, true, expr); // expect-finding: cs.el-injection
        }

        // A typed expression parameter is ordinary LINQ even when a caller's lambda captured request data
        // (BI repository SearchFor, Plan 14 live delta).
        public IQueryable<User> ById(IQueryable<User> users)
        {
            string id = Request.QueryString["id"];
            return SearchFor(users, u => u.Id == id);
        }

        public IQueryable<User> SearchFor(IQueryable<User> users, Expression<Func<User, bool>> predicate)
        {
            return users.Where(predicate);
        }

        // DynamicExpresso: the request text is evaluated as a C# expression.
        public object Expresso()
        {
            string expr = Request.QueryString["e"];
            var interpreter = new Interpreter();
            var r = interpreter.Eval(expr); // expect-finding: cs.el-injection covers: DynamicExpresso
            var lambda = new Interpreter().Parse("x + " + expr, new Parameter("x", typeof(int))); // expect-finding: cs.el-injection covers: DynamicExpresso
            var fn = interpreter.ParseAsDelegate<Func<int, bool>>(expr, "x"); // expect-finding: cs.el-injection covers: DynamicExpresso
            return r;
        }

        // Hardened: a fixed DynamicExpresso expression; request data only as a parameter value.
        public object ExpressoSafe(ExpressionEvaluator evaluator)
        {
            string raw = Request.QueryString["n"];
            var interpreter = new Interpreter();
            evaluator.Eval(raw);
            return interpreter.Eval("x * 2", new Parameter("x", int.Parse(raw)));
        }

        // Hardened: an ordinary LINQ lambda comparing to a request value is not expression injection.
        public IQueryable<User> SearchSafe(IQueryable<User> users)
        {
            string name = Request.QueryString["name"];
            return users.Where(u => u.Name == name);
        }
    }
}
