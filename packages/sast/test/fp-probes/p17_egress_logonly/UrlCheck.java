import java.net.*;
class UrlCheck { void check(String url) throws Exception { InetAddress a = InetAddress.getByName(new URL(url).getHost()); if (a.isLoopbackAddress()) { System.out.println("internal"); } if (url.length() > 2048) throw new IllegalArgumentException("too long"); } }
