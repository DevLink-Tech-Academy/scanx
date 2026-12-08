class CsrfDisabled {
    fun legacy(http: HttpSecurity) {
        http.csrf().disable() // expect-finding: kt.csrf-disabled covers: Spring Security
    }

    fun dsl(http: HttpSecurity) {
        http {
            csrf { disable() } // expect-finding: kt.csrf-disabled covers: Spring Security
        }
    }

    // Hardened.
    fun safe(http: HttpSecurity) {
        http.csrf().csrfTokenRepository(repo())
    }

    fun repo(): Any? = null
}
