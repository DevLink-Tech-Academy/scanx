using System;

namespace Fixtures
{
    public class Deserialization
    {
        public object Binary(System.IO.Stream body)
        {
            string b64;
            b64 = Request.Form["state"];
            return new BinaryFormatter().Deserialize(new System.IO.MemoryStream(Convert.FromBase64String(b64))); // expect-finding: cs.deserialization covers: BinaryFormatter
        }

        public object Los()
        {
            string vs;
            vs = Request.Form["__VIEWSTATE"];
            return new LosFormatter().Deserialize(vs); // expect-finding: cs.deserialization covers: LosFormatter
        }

        public object Soap(System.IO.Stream body)
        {
            string b64;
            b64 = Request.Form["state"];
            return new SoapFormatter().Deserialize(new System.IO.MemoryStream(Convert.FromBase64String(b64))); // expect-finding: cs.deserialization covers: SoapFormatter
        }

        public object NetDataContract()
        {
            string b64;
            b64 = Request.Form["state"];
            return new NetDataContractSerializer().Deserialize(new System.IO.MemoryStream(Convert.FromBase64String(b64))); // expect-finding: cs.deserialization covers: NetDataContractSerializer
        }

        public object ObjectState()
        {
            string vs;
            vs = Request.Form["__VIEWSTATE"];
            return new ObjectStateFormatter().Deserialize(vs); // expect-finding: cs.deserialization covers: ObjectStateFormatter
        }

        // Phase 3: XmlSerializer over a type the request names.
        public object XmlTyped()
        {
            string userType;
            userType = Request.Form["type"];
            var xs = new XmlSerializer(Type.GetType(userType)); // expect-finding: cs.deserialization expect-finding: cs.unsafe-reflection
            return xs.Deserialize(Request.InputStream);
        }

        public object XmlTypedVar()
        {
            string userType;
            userType = Request.QueryString["type"];
            Type t = Type.GetType(userType); // expect-finding: cs.unsafe-reflection
            var xs = new XmlSerializer(t); // expect-finding: cs.deserialization covers: XmlSerializer
            return xs.Deserialize(Request.InputStream);
        }

        // Safe: a fixed type (the payload cannot choose the class), or the bound object's own type.
        public object XmlFixed()
        {
            string body;
            body = Request.Form["xml"];
            var xs = new XmlSerializer(typeof(Settings));
            return xs.Deserialize(new System.IO.StringReader(body));
        }

        public void XmlOwnType()
        {
            string name;
            name = Request.Form["name"];
            var xs = new XmlSerializer(name.GetType());
            xs.Serialize(Response.OutputStream, name);
        }

        // Hardened: a data-only serializer.
        public object Json()
        {
            string s;
            s = Request.Form["state"];
            return System.Text.Json.JsonSerializer.Deserialize<Settings>(s);
        }
    }
}
