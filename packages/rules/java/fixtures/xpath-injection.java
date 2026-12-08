import javax.servlet.http.*;

class XPathInjection {
  void lookup(@RequestParam("n") String name, javax.xml.xpath.XPath xpath, org.w3c.dom.Document doc) throws Exception {
    xpath.evaluate("//user[name='" + name + "']", doc); // expect-finding: java.xpath-injection  covers: javax.xml.xpath
  }
  // Hardened: constant expression.
  void fixed(javax.xml.xpath.XPath xpath, org.w3c.dom.Document doc) throws Exception {
    xpath.evaluate("//user", doc);
  }
  // Depth: dom4j XPath with a request-built expression.
  void dom4j(@RequestParam("n") String name, org.dom4j.Document document) {
    document.selectNodes("//user[name='" + name + "']"); // expect-finding: java.xpath-injection  covers: dom4j
    document.selectSingleNode("//user[name='" + name + "']"); // expect-finding: java.xpath-injection
    DocumentHelper.createXPath("//user[name='" + name + "']"); // expect-finding: java.xpath-injection
  }
  // Hardened: constant expressions; the value is bound through a variable context.
  void dom4jSafe(@RequestParam("n") String name, org.dom4j.Document document) {
    document.selectNodes("//user");
    org.dom4j.XPath xp = DocumentHelper.createXPath("//user[name=$name]");
    xp.setVariableContext(new SimpleVariableContext());
    document.selectSingleNode("/users/user[1]");
  }
}
