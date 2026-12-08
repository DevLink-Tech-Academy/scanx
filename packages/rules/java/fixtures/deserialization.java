import java.io.ObjectInputStream;
import java.io.FileInputStream;

class Deserialization {
  void vulnerable(javax.servlet.http.HttpServletRequest request) throws Exception {
    ObjectInputStream in = new ObjectInputStream(request.getInputStream()); // expect-finding: java.deserialization  covers: ObjectInputStream
  }
  // A request body bound as raw bytes is the payload (FP tuning review I1).
  void rawBody(@RequestBody byte[] body) throws Exception {
    Object o = new ObjectInputStream(new java.io.ByteArrayInputStream(body)).readObject(); // expect-finding: java.deserialization
  }
  void safe() throws Exception {
    ObjectInputStream in = new ObjectInputStream(new FileInputStream("data.bin"));
  }
  // Plan 7 Task 7: more deserializers.
  void xmlDecoder(@RequestParam("x") String x) {
    new java.beans.XMLDecoder(new java.io.ByteArrayInputStream(x.getBytes())); // expect-finding: java.deserialization  covers: XMLDecoder
  }
  void xstream(@RequestParam("x") String x, XStream xstream) {
    xstream.fromXML(x); // expect-finding: java.deserialization  covers: XStream
  }
  void kryo(javax.servlet.http.HttpServletRequest request, Kryo kryo) throws Exception {
    kryo.readObject(new Input(request.getInputStream()), Object.class); // expect-finding: java.deserialization  covers: Kryo
  }
  // Depth (phase 3): Hessian binary deserialization over the request body.
  Object hessian(javax.servlet.http.HttpServletRequest request) throws Exception {
    return new HessianInput(request.getInputStream()).readObject(); // expect-finding: java.deserialization  covers: Hessian
  }
  Object hessian2(javax.servlet.http.HttpServletRequest request) throws Exception {
    Hessian2Input in = new Hessian2Input(request.getInputStream()); // expect-finding: java.deserialization
    return in.readObject();
  }
  Object hessianSafe() throws Exception {
    return new Hessian2Input(new FileInputStream("cache.bin")).readObject();
  }
}
