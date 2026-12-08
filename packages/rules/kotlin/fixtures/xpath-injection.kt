class XpathInjection {
    fun lookup(request: javax.servlet.http.HttpServletRequest, xpath: javax.xml.xpath.XPath, doc: Any) {
        val name = request.getParameter("name")
        xpath.evaluate("//user[@name='" + name + "']", doc) // expect-finding: kt.xpath-injection covers: javax.xml.xpath
    }

    // Hardened: a constant expression.
    fun lookupSafe(xpath: javax.xml.xpath.XPath, doc: Any) {
        xpath.evaluate("//user[@name=\$name]", doc)
    }
}
