class LdapInjection {
    fun find(request: javax.servlet.http.HttpServletRequest, ctx: javax.naming.directory.DirContext) {
        val user = request.getParameter("user")
        ctx.search("ou=people", "(uid=" + user + ")", null) // expect-finding: kt.ldap-injection covers: JNDI DirContext
    }

    // Hardened: the value is filter-encoded.
    fun findSafe(request: javax.servlet.http.HttpServletRequest, ctx: javax.naming.directory.DirContext) {
        val user = LdapEncoder.filterEncode(request.getParameter("user"))
        ctx.search("ou=people", "(uid=" + user + ")", null)
    }

    // Depth: Spring LDAP.
    fun spring(request: javax.servlet.http.HttpServletRequest, ldapTemplate: LdapTemplate, mapper: AttributesMapper<String>) {
        val user = request.getParameter("user")
        ldapTemplate.search("ou=people", "(uid=" + user + ")", mapper) // expect-finding: kt.ldap-injection covers: Spring LDAP
    }

    // Hardened: the value is filter-encoded.
    fun springSafe(request: javax.servlet.http.HttpServletRequest, ldapTemplate: LdapTemplate, mapper: AttributesMapper<String>) {
        val user = LdapEncoder.filterEncode(request.getParameter("user"))
        ldapTemplate.search("ou=people", "(uid=" + user + ")", mapper)
    }
}

// Depth phase 1: UnboundID LDAP SDK.
class KtUnboundId {
    fun search(request: javax.servlet.http.HttpServletRequest, connection: LDAPConnection) {
        val user = request.getParameter("user")
        connection.search("ou=people,dc=example,dc=com", SearchScope.SUB, "(uid=" + user + ")") // expect-finding: kt.ldap-injection covers: UnboundID LDAP SDK
    }

    fun filter(request: javax.servlet.http.HttpServletRequest, connection: LDAPConnection) {
        val user = request.getParameter("user")
        val f = Filter.create("(uid=$user)") // expect-finding: kt.ldap-injection covers: UnboundID LDAP SDK
        connection.search("ou=people,dc=example,dc=com", SearchScope.SUB, f) // expect-finding: kt.ldap-injection covers: UnboundID LDAP SDK
    }

    // Hardened: the value is encoded with Filter.encodeValue.
    fun searchSafe(request: javax.servlet.http.HttpServletRequest, connection: LDAPConnection) {
        val user = Filter.encodeValue(request.getParameter("user"))
        connection.search("ou=people,dc=example,dc=com", SearchScope.SUB, "(uid=" + user + ")")
        Filter.create("(uid=$user)")
    }
}
