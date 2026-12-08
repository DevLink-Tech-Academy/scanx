class UnsafeReflection {
  void forName(@RequestParam("c") String cls) throws Exception {
    Class.forName(cls).newInstance(); // expect-finding: java.unsafe-reflection  covers: Class.forName
  }
  void method(@RequestParam("m") String name, Object target) throws Exception {
    target.getClass().getMethod(name).invoke(target); // expect-finding: java.unsafe-reflection  covers: java.lang.reflect
  }
  // Hardened: constant class name; getField on a non-Class object (a form / record API).
  void fixed(@RequestParam("f") String f, Form form) throws Exception {
    Class.forName("com.example.Plugin");
    form.getField(f);
  }
  // Depth: a class loader resolving a request-chosen name.
  void loader(@RequestParam("c") String cls, ClassLoader classLoader) throws Exception {
    classLoader.loadClass(cls); // expect-finding: java.unsafe-reflection  covers: ClassLoader.loadClass
  }
  void loaderSafe(ClassLoader classLoader) throws Exception {
    classLoader.loadClass("com.example.Plugin");
  }
  // Depth (phase 3): Commons BeanUtils property / method names chosen by the request.
  void beanUtils(@RequestParam("prop") String prop, @RequestParam("v") String v, Object bean) throws Exception {
    BeanUtils.setProperty(bean, prop, v); // expect-finding: java.unsafe-reflection  covers: Apache Commons BeanUtils
    PropertyUtils.getProperty(bean, prop); // expect-finding: java.unsafe-reflection
    BeanUtils.getProperty(bean, prop); // expect-finding: java.unsafe-reflection
    PropertyUtils.setProperty(bean, prop, v); // expect-finding: java.unsafe-reflection
    MethodUtils.invokeMethod(bean, prop); // expect-finding: java.unsafe-reflection
  }
  // Hardened: fixed property / method names; only the value is from the request.
  void beanUtilsSafe(@RequestParam("v") String v, Object bean) throws Exception {
    BeanUtils.setProperty(bean, "displayName", v);
    PropertyUtils.setProperty(bean, "displayName", v);
    MethodUtils.invokeMethod(bean, "refresh", v);
  }
}
class Form { Object getField(String n) { return null; } }
