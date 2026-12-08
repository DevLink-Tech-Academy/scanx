using System;
using System.IO;
using System.Xml;

namespace Fixtures
{
    public class PolymorphicJson
    {
        public object Settings()
        {
            return new Newtonsoft.Json.JsonSerializerSettings { TypeNameHandling = Newtonsoft.Json.TypeNameHandling.All }; // expect-finding: cs.polymorphic-json covers: Newtonsoft.Json
        }

        public void Mutate(Newtonsoft.Json.JsonSerializerSettings s)
        {
            s.TypeNameHandling = TypeNameHandling.Auto; // expect-finding: cs.polymorphic-json covers: Newtonsoft.Json
        }

        public object Legacy()
        {
            return new System.Web.Script.Serialization.JavaScriptSerializer(new SimpleTypeResolver()); // expect-finding: cs.polymorphic-json covers: JavaScriptSerializer
        }

        // Hardened.
        public object Safe()
        {
            return new Newtonsoft.Json.JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        }
    }
}
