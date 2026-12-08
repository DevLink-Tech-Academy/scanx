import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

// Phase 4 safe case: an OkHttp socket factory with a validating trust manager
// (a private CA loaded into a key store) — no trust-all manager in this file.
class OkHttpPinnedCa {
  Object client(okhttp3.OkHttpClient.Builder builder, java.security.KeyStore caStore) throws Exception {
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(caStore);
    X509TrustManager tm = (X509TrustManager) tmf.getTrustManagers()[0];
    SSLContext ctx = SSLContext.getInstance("TLSv1.3");
    ctx.init(null, new javax.net.ssl.TrustManager[] { tm }, null);
    builder.sslSocketFactory(ctx.getSocketFactory(), tm);
    return builder.build();
  }
}
