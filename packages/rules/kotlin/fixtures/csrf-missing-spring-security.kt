// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
// Spring Security configured (Kotlin DSL): CSRF protection is on by default.
import javax.servlet.http.HttpServletRequest

@Configuration
class SecurityConfig {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http {
            authorizeHttpRequests { authorize(anyRequest, authenticated) }
        }
        return http.build()
    }
}

@RestController
class TransferController {
    @PostMapping("/transfer")
    fun transfer(request: HttpServletRequest, to: String): String {
        val user = request.getSession().getAttribute("user")
        return "ok"
    }
}
