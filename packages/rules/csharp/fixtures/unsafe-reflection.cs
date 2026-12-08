using System;

namespace Fixtures
{
    public class UnsafeReflection
    {
        public object ByName()
        {
            string t;
            t = Request.QueryString["type"];
            return Activator.CreateInstance(Type.GetType(t)); // expect-finding: cs.unsafe-reflection covers: Type.GetType covers: Activator.CreateInstance
        }

        public object Plugin()
        {
            string a;
            a = Request.QueryString["asm"];
            return Assembly.Load(a); // expect-finding: cs.unsafe-reflection covers: Assembly.Load
        }

        public object Invoke(object target)
        {
            string m;
            m = Request.QueryString["method"];
            return target.GetType().GetMethod(m).Invoke(target, null); // expect-finding: cs.unsafe-reflection covers: MethodInfo.Invoke
        }

        // Hardened: constant type.
        public object Fixed()
        {
            return Activator.CreateInstance(Type.GetType("Fixtures.Plugin"));
        }
    }
}
