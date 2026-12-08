import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class XxeEnabled {
  void dom(DocumentBuilderFactory f) throws Exception {
    f.setExpandEntityReferences(true); // expect-finding: java.xxe-enabled  covers: DocumentBuilderFactory
    f.setFeature("http://xml.org/sax/features/external-general-entities", true); // expect-finding: java.xxe-enabled
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false); // expect-finding: java.xxe-enabled
  }
  void stax(XMLInputFactory f) {
    f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true); // expect-finding: java.xxe-enabled  covers: StAX XMLInputFactory
  }
  Object factoryDefaults(String xml) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); // expect-finding: java.xxe-enabled
    return dbf.newDocumentBuilder();
  }
  Object factoryHardened(String xml) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    return dbf.newDocumentBuilder();
  }
  // Hardened.
  void domSafe(DocumentBuilderFactory f) throws Exception {
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    f.setExpandEntityReferences(false);
    f.setFeature("http://xml.org/sax/features/external-general-entities", false);
  }
  // Depth: other JAXP factories created with their defaults.
  Object sax() throws Exception {
    return SAXParserFactory.newInstance().newSAXParser(); // expect-finding: java.xxe-enabled  covers: SAXParserFactory
  }
  Object transformer() throws Exception {
    return TransformerFactory.newInstance().newTransformer(); // expect-finding: java.xxe-enabled  covers: TransformerFactory
  }
  Object saxHardened() throws Exception {
    SAXParserFactory spf = SAXParserFactory.newInstance();
    spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    return spf.newSAXParser();
  }
  // Depth (phase 3): dom4j SAXReader created with its defaults.
  Object dom4j(java.io.InputStream in) throws Exception {
    SAXReader saxReader = new SAXReader(); // expect-finding: java.xxe-enabled  covers: dom4j SAXReader
    return saxReader.read(in);
  }
  Object dom4jHardened(java.io.InputStream in) throws Exception {
    SAXReader saxReader = new SAXReader();
    saxReader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    return saxReader.read(in);
  }
  // Depth (phase 3): JAXB unmarshalling a raw stream (no secure parser in between).
  Object jaxb(java.io.InputStream in) throws Exception {
    return JAXBContext.newInstance(Order.class).createUnmarshaller().unmarshal(in); // expect-finding: java.xxe-enabled  covers: JAXB Unmarshaller
  }
  Object jaxbNamed(java.io.InputStream in, JAXBContext ctx) throws Exception {
    Unmarshaller jaxbUnmarshaller = ctx.createUnmarshaller();
    return jaxbUnmarshaller.unmarshal(in); // expect-finding: java.xxe-enabled
  }
  // Hardened: the stream goes through an XMLInputFactory with DTDs off.
  Object jaxbHardened(java.io.InputStream in, JAXBContext ctx) throws Exception {
    XMLInputFactory xif = XMLInputFactory.newFactory();
    xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    Unmarshaller jaxbUnmarshaller = ctx.createUnmarshaller();
    return jaxbUnmarshaller.unmarshal(xif.createXMLStreamReader(in));
  }
  // Not JAXB: an ordinary codec with an unmarshal method.
  Object codec(byte[] in, MessageCodec codec) throws Exception {
    return codec.unmarshal(in);
  }
}
