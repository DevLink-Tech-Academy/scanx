import java.io.ObjectInputStream

class Deserialization {
    fun read(request: HttpServletRequest) {
        ObjectInputStream(request.getInputStream()).readObject() // expect-finding: kt.deserialization covers: ObjectInputStream
    }

    // Hardened: a stream from a trusted local resource.
    fun trusted() {
        ObjectInputStream(javaClass.getResourceAsStream("/defaults.bin")).readObject()
    }

    // Depth: java.beans.XMLDecoder.
    fun xml(request: HttpServletRequest) {
        XMLDecoder(request.getInputStream()).readObject() // expect-finding: kt.deserialization covers: XMLDecoder
    }

    // Hardened: a trusted local resource.
    fun xmlTrusted() {
        XMLDecoder(javaClass.getResourceAsStream("/defaults.xml")).readObject()
    }

    // Depth: XStream.fromXML over request data, no type allow-list.
    fun xstream(request: HttpServletRequest, xstream: XStream) {
        xstream.fromXML(request.getParameter("x")) // expect-finding: kt.deserialization covers: XStream
    }

    // Hardened: an explicit type allow-list on the same XStream in the same function.
    fun xstreamAllowList(request: HttpServletRequest, xstream: XStream) {
        xstream.allowTypes(arrayOf(Order::class.java))
        xstream.fromXML(request.getParameter("x"))
    }

    // Hardened: a trusted local resource.
    fun xstreamTrusted(xstream: XStream) {
        xstream.fromXML(javaClass.getResourceAsStream("/defaults.xml"))
    }

    // Ordinary receiver of the same method name (not an XStream).
    fun converter(request: HttpServletRequest, converter: OrderConverter) {
        converter.fromXML(request.getParameter("x"))
    }

    // Fix pass: an ACL's addPermission is not an XStream allow-list for ObjectInputStream.
    fun aclThenDeserialize(request: HttpServletRequest, acl: MutableAcl) {
        acl.addPermission(user, "READ")
        ObjectInputStream(request.getInputStream()).readObject() // expect-finding: kt.deserialization
    }
}
