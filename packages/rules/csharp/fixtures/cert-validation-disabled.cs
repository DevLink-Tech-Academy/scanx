using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;

namespace Fixtures
{
    public class CertValidationDisabled
    {
        public void Global()
        {
            ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true; // expect-finding: cs.cert-validation-disabled covers: ServicePointManager
        }

        public HttpClientHandler Handler()
        {
            var h = new HttpClientHandler();
            h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // expect-finding: cs.cert-validation-disabled covers: HttpClientHandler
            return h;
        }

        public void Stream(System.Net.Security.SslClientAuthenticationOptions o)
        {
            o.RemoteCertificateValidationCallback = (sender, cert, chain, errors) => true; // expect-finding: cs.cert-validation-disabled covers: SslStream
        }

        // Hardened: default validation.
        public HttpClientHandler Safe()
        {
            return new HttpClientHandler();
        }
    }
}
