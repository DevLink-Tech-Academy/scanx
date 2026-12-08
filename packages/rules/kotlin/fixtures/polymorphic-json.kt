import com.fasterxml.jackson.databind.ObjectMapper

class PolymorphicJson {
    fun legacy(m: ObjectMapper) {
        m.enableDefaultTyping() // expect-finding: kt.polymorphic-json covers: Jackson
    }

    // Hardened.
    fun safe(): ObjectMapper = ObjectMapper()
}

// Plan 9 Task 4: @JsonTypeInfo(use = Id.CLASS).
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, include = JsonTypeInfo.As.PROPERTY) // expect-finding: kt.polymorphic-json covers: Jackson
abstract class PolyClass
// Hardened: logical type names.
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
abstract class PolyNamed

// Depth: Fastjson autoType.
class FastjsonAutoType {
    fun enable(c: ParserConfig) {
        c.setAutoTypeSupport(true) // expect-finding: kt.polymorphic-json covers: Fastjson
    }

    // Hardened.
    fun disable(c: ParserConfig) {
        c.setAutoTypeSupport(false)
    }
}
