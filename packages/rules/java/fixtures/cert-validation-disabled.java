import javax.net.ssl.HttpsURLConnection;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.ssl.TrustAllStrategy;

class CertValidationDisabled {
  void anyHost() {
    HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true); // expect-finding: java.cert-validation-disabled  covers: HttpsURLConnection
  }
  void noop(HttpsURLConnection c) {
    c.setHostnameVerifier(NoopHostnameVerifier.INSTANCE); // expect-finding: java.cert-validation-disabled
  }
  Object trustAll() {
    return new TrustAllStrategy(); // expect-finding: java.cert-validation-disabled  covers: Apache HttpClient
  }
  // Hardened: a verifier that actually checks.
  void strict(HttpsURLConnection c, javax.net.ssl.HostnameVerifier v) {
    c.setHostnameVerifier(v);
  }
}

// Plan 9 Task 4: empty X509TrustManager.checkServerTrusted.
class TrustAll implements javax.net.ssl.X509TrustManager {
  public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) {}
  @Override // expect-finding: java.cert-validation-disabled  covers: X509TrustManager
  public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
    // trust everyone
  }
  public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
}
class TrustAllExtended extends javax.net.ssl.X509ExtendedTrustManager {
  public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType, java.net.Socket s) {} // expect-finding: java.cert-validation-disabled
}
// Phase 4: OkHttp builder with an accept-all hostname verifier / trust-all socket factory.
class OkHttpTrustAll {
  Object client(okhttp3.OkHttpClient.Builder builder, javax.net.ssl.SSLSocketFactory sf) {
    builder.hostnameVerifier((hostname, session) -> true); // expect-finding: java.cert-validation-disabled  covers: OkHttp
    X509TrustManager trustAll = new X509TrustManager() {
      public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) {}
      public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {} // expect-finding: java.cert-validation-disabled
      public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
    };
    builder.sslSocketFactory(sf, trustAll); // expect-finding: java.cert-validation-disabled
    return builder.build();
  }
  // Hardened: the default OkHttp verifier.
  Object strict(okhttp3.OkHttpClient.Builder builder) {
    builder.hostnameVerifier(okhttp3.internal.tls.OkHostnameVerifier.INSTANCE);
    return builder.build();
  }
}
// Hardened: delegates to the platform trust manager.
class TrustDelegating implements javax.net.ssl.X509TrustManager {
  private final javax.net.ssl.X509TrustManager delegate;
  TrustDelegating(javax.net.ssl.X509TrustManager d) { delegate = d; }
  public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) throws java.security.cert.CertificateException { delegate.checkClientTrusted(chain, authType); }
  public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) throws java.security.cert.CertificateException { delegate.checkServerTrusted(chain, authType); }
  public java.security.cert.X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
}
