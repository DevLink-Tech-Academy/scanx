using System;

namespace Fixtures
{
    public class CodeInjection
    {
        public object Script()
        {
            string code;
            code = Request.Form["code"];
            return CSharpScript.EvaluateAsync(code); // expect-finding: cs.code-injection covers: Roslyn CSharpScript
        }

        public object Compute(System.Data.DataTable table)
        {
            string expr;
            expr = Request.QueryString["expr"];
            return table.Compute(expr, ""); // expect-finding: cs.code-injection covers: DataTable.Compute
        }

        // Hardened: constant script.
        public object Fixed()
        {
            return CSharpScript.EvaluateAsync("1 + 1");
        }

        public object CodeDom()
        {
            string body = Request.Form["body"];
            var provider = new CSharpCodeProvider();
            var parameters = new CompilerParameters { GenerateInMemory = true };
            return provider.CompileAssemblyFromSource(parameters, "public class C { " + body + " }"); // expect-finding: cs.code-injection covers: CodeDOM
        }

        // Hardened: CodeDOM compiles a fixed source.
        public object CodeDomFixed()
        {
            var provider = CodeDomProvider.CreateProvider("CSharp");
            return provider.CompileAssemblyFromSource(new CompilerParameters(), "public class C { }");
        }

        public object JintExecute()
        {
            string script = Request.Form["script"];
            var engine = new Engine();
            engine.Execute(script); // expect-finding: cs.code-injection covers: Jint
            return new Engine().Evaluate("1 + " + script); // expect-finding: cs.code-injection covers: Jint
        }

        // Hardened: a fixed script; request data only as a bound value.
        public object JintFixed(IDbConnection conn)
        {
            string name = Request.Form["name"];
            var engine = new Engine().SetValue("name", name);
            conn.Execute("UPDATE audit SET seen = 1");
            return engine.Evaluate("name.toUpperCase()");
        }

        // Hardened: a rules / search engine's Execute / Evaluate is not a script engine.
        public object NotScriptEngines(IRulesEngine _rulesEngine, ISearchEngine _searchEngine, IWorkflowEngine workflowEngine)
        {
            string q = Request.Form["q"];
            _rulesEngine.Execute(q);
            workflowEngine.Execute(q);
            return _searchEngine.Evaluate(q);
        }

        public object ClearScriptV8()
        {
            string src = Request.QueryString["src"];
            using var v8 = new V8ScriptEngine();
            v8.Execute(src); // expect-finding: cs.code-injection covers: ClearScript
            var js = new JScriptEngine();
            return js.Evaluate("(" + src + ")"); // expect-finding: cs.code-injection covers: ClearScript
        }

        // Hardened: a fixed ClearScript program; request data only as a host object.
        public object ClearScriptFixed()
        {
            string src = Request.QueryString["src"];
            using var engine = new V8ScriptEngine();
            engine.AddHostObject("input", src);
            return engine.Evaluate("input.length");
        }
    }
}
