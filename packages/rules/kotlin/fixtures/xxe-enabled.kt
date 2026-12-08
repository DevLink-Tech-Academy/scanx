import javax.xml.parsers.DocumentBuilderFactory

class XxeEnabled {
    fun dom(f: DocumentBuilderFactory) {
        f.isExpandEntityReferences = true // expect-finding: kt.xxe-enabled covers: DocumentBuilderFactory
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false) // expect-finding: kt.xxe-enabled covers: DocumentBuilderFactory
    }

    // Hardened.
    fun safe(f: DocumentBuilderFactory) {
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    }

    // Depth: SAX and StAX.
    fun sax(f: javax.xml.parsers.SAXParserFactory) {
        f.setFeature("http://xml.org/sax/features/external-general-entities", true) // expect-finding: kt.xxe-enabled covers: SAXParserFactory
    }

    fun stax(f: javax.xml.stream.XMLInputFactory) {
        f.setProperty(javax.xml.stream.XMLInputFactory.SUPPORT_DTD, true) // expect-finding: kt.xxe-enabled covers: XMLInputFactory
    }

    // Hardened.
    fun saxSafe(f: javax.xml.parsers.SAXParserFactory) {
        f.setFeature("http://xml.org/sax/features/external-general-entities", false)
    }

    fun staxSafe(f: javax.xml.stream.XMLInputFactory) {
        f.setProperty(javax.xml.stream.XMLInputFactory.SUPPORT_DTD, false)
    }
}
