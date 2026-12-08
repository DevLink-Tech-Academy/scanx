using System;
using System.IO;
using System.Xml;

namespace Fixtures
{
    public class XxeEnabled
    {
        public XmlReaderSettings Settings()
        {
            var s = new XmlReaderSettings();
            s.DtdProcessing = DtdProcessing.Parse; // expect-finding: cs.xxe-enabled covers: XmlReaderSettings
            s.XmlResolver = new XmlUrlResolver(); // expect-finding: cs.xxe-enabled covers: XmlResolver
            return s;
        }

        public void Legacy(XmlReaderSettings s)
        {
            s.ProhibitDtd = false; // expect-finding: cs.xxe-enabled covers: XmlReaderSettings
        }

        // Phase 3: XmlTextReader parses DTDs by default (and resolves external entities before .NET 4.5.2).
        public XmlDocument LoadLegacy(Stream body)
        {
            var reader = new XmlTextReader(body); // expect-finding: cs.xxe-enabled covers: XmlTextReader
            var doc = new XmlDocument();
            doc.Load(reader);
            return doc;
        }

        // Hardened XmlTextReader: DTDs prohibited, or no resolver.
        public XmlDocument LoadLegacySafe(Stream body)
        {
            var reader = new XmlTextReader(body);
            reader.DtdProcessing = DtdProcessing.Prohibit;
            var doc = new XmlDocument();
            doc.Load(reader);
            return doc;
        }

        public XmlDocument LoadLegacyNoResolver(Stream body)
        {
            var reader = new XmlTextReader(body) { XmlResolver = null };
            var doc = new XmlDocument();
            doc.Load(reader);
            return doc;
        }

        public void LoadLegacyNoResolverStatement(Stream body)
        {
            XmlTextReader reader = new XmlTextReader(body);
            reader.XmlResolver = null;
            while (reader.Read()) { }
        }

        // Hardened.
        public XmlReaderSettings Safe()
        {
            return new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        }
    }
}
