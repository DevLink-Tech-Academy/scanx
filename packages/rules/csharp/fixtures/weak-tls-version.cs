using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;

namespace Fixtures
{
    public class WeakTlsVersion
    {
        public void Legacy()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls; // expect-finding: cs.weak-tls-version covers: ServicePointManager
        }

        public void LegacySsl(System.Net.Security.SslStream s)
        {
            s.AuthenticateAsClient("h", null, SslProtocols.Tls11, true); // expect-finding: cs.weak-tls-version covers: SslStream
        }

        // Hardened: TLS 1.2+.
        public void Modern()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        }
    }
}
