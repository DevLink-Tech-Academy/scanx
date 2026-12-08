import com.fasterxml.jackson.databind.ObjectMapper;

class PolymorphicJson {
  ObjectMapper legacy() {
    ObjectMapper m = new ObjectMapper();
    m.enableDefaultTyping(); // expect-finding: java.polymorphic-json  covers: Jackson
    return m;
  }
  ObjectMapper modern(ObjectMapper m, Object validator) {
    m.activateDefaultTyping(null, ObjectMapper.DefaultTyping.NON_FINAL); // expect-finding: java.polymorphic-json
    return m;
  }
  void fastjson(com.alibaba.fastjson.parser.ParserConfig c) {
    c.setAutoTypeSupport(true); // expect-finding: java.polymorphic-json  covers: Fastjson
  }
  // Hardened: no default typing.
  ObjectMapper safe() {
    return new ObjectMapper();
  }
}

// Plan 9 Task 4: @JsonTypeInfo(use = Id.CLASS).
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS) // expect-finding: java.polymorphic-json
abstract class PolyClass {}
@JsonTypeInfo(include = JsonTypeInfo.As.PROPERTY, use = JsonTypeInfo.Id.MINIMAL_CLASS, property = "@c") // expect-finding: java.polymorphic-json
abstract class PolyMinimal {}
class PolyField {
  @JsonTypeInfo(use = Id.CLASS, include = JsonTypeInfo.As.PROPERTY) // expect-finding: java.polymorphic-json
  Object payload;
}
// Hardened: logical type names.
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY)
abstract class PolyNamed {}
