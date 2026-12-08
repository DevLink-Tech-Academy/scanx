import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

class UnsafeYamlLoad {
    fun load(doc: String): Any = Yaml().load(doc) // expect-finding: kt.unsafe-yaml-load covers: SnakeYAML

    // Hardened.
    fun safe(doc: String): Any = Yaml(SafeConstructor()).load(doc)
}
