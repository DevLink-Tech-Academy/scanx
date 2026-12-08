class ClickjackingDisabled {
    fun legacy(http: HttpSecurity) {
        http.headers().frameOptions().disable() // expect-finding: kt.clickjacking-disabled covers: Spring Security
    }

    fun dsl(http: HttpSecurity) {
        http {
            headers {
                frameOptions { disable() } // expect-finding: kt.clickjacking-disabled covers: Spring Security
            }
        }
    }

    // Hardened.
    fun safe(http: HttpSecurity) {
        http.headers().frameOptions().sameOrigin()
    }
}
