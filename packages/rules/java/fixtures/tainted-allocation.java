class TaintedAllocation {
  byte[] buf(@RequestParam("n") int n) {
    return new byte[n]; // expect-finding: java.tainted-allocation  covers: Java arrays
  }
  String rep(@RequestParam("n") int n) {
    return "x".repeat(n); // expect-finding: java.tainted-allocation  covers: String.repeat
  }
  // Hardened: clamped.
  byte[] bufSafe(@RequestParam("n") int n) {
    return new byte[Math.min(n, 4096)];
  }
  // Depth: NIO buffers.
  java.nio.ByteBuffer buffer(@RequestParam("n") int n) {
    return ByteBuffer.allocate(n); // expect-finding: java.tainted-allocation  covers: java.nio ByteBuffer
  }
  java.nio.ByteBuffer bufferSafe(@RequestParam("n") int n) {
    return ByteBuffer.allocate(Math.min(n, 4096));
  }
  // Depth: collection / builder initial capacity.
  java.util.List<String> list(@RequestParam("n") int n) {
    return new ArrayList<>(n); // expect-finding: java.tainted-allocation  covers: Collections capacity
  }
  java.util.Map<String, String> map(@RequestParam("n") int n) {
    return new HashMap<>(n); // expect-finding: java.tainted-allocation  covers: Collections capacity
  }
  StringBuilder builder(@RequestParam("n") int n) {
    return new StringBuilder(n); // expect-finding: java.tainted-allocation  covers: Collections capacity
  }
  // Hardened: clamped capacity.
  java.util.List<String> listSafe(@RequestParam("n") int n) {
    return new ArrayList<>(Math.min(n, 1000));
  }
  // Not a capacity: copying request text / a bound list is bounded by the request itself.
  StringBuilder builderCopy(@RequestParam("q") String q) {
    return new StringBuilder(q);
  }
  List<String> listCopy(@RequestBody List<String> items) {
    return new ArrayList<>(items);
  }
  StringBuilder builderLocalCopy(HttpServletRequest request) {
    String q = request.getParameter("q");
    return new StringBuilder(q);
  }
  StringBuilder builderLocalSize(HttpServletRequest request) {
    int size = Integer.parseInt(request.getParameter("size"));
    return new StringBuilder(size); // expect-finding: java.tainted-allocation  covers: Collections capacity
  }
  Map<String, String> mapCopy(HttpServletResponse res, @RequestParam Map<String, String> params) {
    return new HashMap<>(params);
  }
  // Not a capacity (OWASP Benchmark shape): a String declared, then reassigned from the request.
  void benchmarkCopy(HttpServletRequest request) {
    String param = "";
    java.util.Enumeration<String> headers = request.getHeaders("X");
    if (headers != null && headers.hasMoreElements()) param = headers.nextElement();
    StringBuilder sbxyz = new StringBuilder(param);
  }
  // Not a capacity (WebGoat shape): a string expression.
  StringBuilder concatCopy(@RequestParam("s") String s) {
    return new StringBuilder("import java.sql.*; " + s);
  }
  // Inline parse of a request value is a capacity.
  List<String> inlineParse(HttpServletRequest request) {
    return new ArrayList<>(Integer.parseInt(request.getParameter("n"))); // expect-finding: java.tainted-allocation
  }
}
