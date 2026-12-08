import javax.net.ssl.SSLContext;

class WeakTlsVersion {
  void legacy() throws Exception {
    SSLContext.getInstance("TLSv1"); // expect-finding: java.weak-tls-version  covers: JCA SSLContext
  }
  void ssl() throws Exception {
    SSLContext.getInstance("SSL"); // expect-finding: java.weak-tls-version
  }
  // Hardened: TLS 1.2+.
  void modern() throws Exception {
    SSLContext.getInstance("TLSv1.3");
  }
  // Phase 4: enabled protocols on a socket / engine.
  void socket(javax.net.ssl.SSLSocket sock) {
    sock.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2"}); // expect-finding: java.weak-tls-version  covers: SSLSocket / SSLEngine
  }
  void engine(javax.net.ssl.SSLEngine sslEngine) {
    sslEngine.setEnabledProtocols(new String[] {"SSLv3"}); // expect-finding: java.weak-tls-version
  }
  // Phase 4: OkHttp ConnectionSpec.
  Object okhttpSpec() {
    return new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0).build(); // expect-finding: java.weak-tls-version  covers: OkHttp
  }
  Object okhttpSpecString() {
    return new ConnectionSpec.Builder(true).tlsVersions("TLSv1.1").build(); // expect-finding: java.weak-tls-version
  }
  // Hardened: TLS 1.2+ only.
  Object modernProtocols(javax.net.ssl.SSLSocket sock) {
    sock.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
    return new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3).build();
  }
}
