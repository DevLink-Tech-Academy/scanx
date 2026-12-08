import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.constructor.SafeConstructor;

class UnsafeYamlLoad {
  Object load(String doc) {
    Yaml yaml = new Yaml(); // expect-finding: java.unsafe-yaml-load  covers: SnakeYAML
    return yaml.load(doc);
  }
  Object typed(String doc) {
    return new Yaml(new Constructor(Object.class)).load(doc); // expect-finding: java.unsafe-yaml-load
  }
  // Hardened: SafeConstructor.
  Object safe(String doc) {
    return new Yaml(new SafeConstructor()).load(doc);
  }
  // Depth (phase 3): YamlBeans honours class tags (!com.example.Gadget) by default.
  Object yamlBeans(String doc) throws Exception {
    return new YamlReader(doc).read(); // expect-finding: java.unsafe-yaml-load  covers: YamlBeans
  }
  // Hardened: class tags ignored.
  Object yamlBeansSafe(String doc) throws Exception {
    YamlConfig config = new YamlConfig();
    config.readConfig.setClassTags(false);
    return new YamlReader(doc, config).read();
  }
}
