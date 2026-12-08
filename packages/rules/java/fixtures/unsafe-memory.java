import sun.misc.Unsafe;

class UnsafeMemory {
  long alloc(@RequestParam("n") long n, Unsafe unsafe) {
    return unsafe.allocateMemory(n); // expect-finding: java.unsafe-memory  covers: sun.misc.Unsafe
  }
  // The usual static-field name (Plan 14 review minor).
  static final Unsafe UNSAFE = null;
  long allocUpper(@RequestParam("n") long n) {
    return UNSAFE.allocateMemory(n); // expect-finding: java.unsafe-memory
  }
  // Hardened: constant size.
  long allocSafe(Unsafe unsafe) {
    return unsafe.allocateMemory(4096);
  }
}
