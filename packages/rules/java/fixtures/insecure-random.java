import java.util.Random;

class InsecureRandom {
  String generateResetToken() {
    return Long.toString(new Random().nextLong()); // expect-finding: java.insecure-random  covers: java.util.Random
  }
  String sessionId() {
    return Double.toString(Math.random()); // expect-finding: java.insecure-random  covers: Math.random
  }
  // Hardened: SecureRandom for secrets; plain Random for non-security use.
  String generateResetTokenSafe() {
    return Long.toString(new java.security.SecureRandom().nextLong());
  }
  int shuffleCards() {
    return new Random().nextInt(52);
  }
  // Depth: ThreadLocalRandom for an OTP.
  long otpCode() {
    return ThreadLocalRandom.current().nextLong(); // expect-finding: java.insecure-random  covers: ThreadLocalRandom
  }
  int jitter() {
    return ThreadLocalRandom.current().nextInt(100);
  }
  // Phase 4: Commons Lang RandomStringUtils (java.util.Random based).
  String apiKey() {
    return RandomStringUtils.randomAlphanumeric(32); // expect-finding: java.insecure-random  covers: Commons Lang RandomStringUtils
  }
  String passwordResetToken() {
    return org.apache.commons.lang3.RandomStringUtils.random(40, true, true); // expect-finding: java.insecure-random
  }
  String verificationCode() {
    return RandomStringUtils.randomNumeric(6); // expect-finding: java.insecure-random
  }
  String csrfTokens() {
    String a = RandomStringUtils.randomAlphabetic(24); // expect-finding: java.insecure-random
    String b = RandomStringUtils.randomAscii(24); // expect-finding: java.insecure-random
    String c = RandomStringUtils.randomPrint(24); // expect-finding: java.insecure-random
    return a + b + c + RandomStringUtils.randomGraph(24); // expect-finding: java.insecure-random
  }
  // Hardened: the secure() generator or an explicit SecureRandom; non-security names.
  String apiKeySecure() {
    return RandomStringUtils.secure().nextAlphanumeric(32);
  }
  String resetTokenSecureRandom() {
    return RandomStringUtils.random(40, 0, 0, true, true, null, new java.security.SecureRandom());
  }
  String tempFileName() {
    return RandomStringUtils.randomAlphanumeric(8);
  }
  // Issuing tokens (plural) is still a security context (WebGoat JWTRefreshEndpoint shape).
  String createNewTokens() {
    return RandomStringUtils.randomAlphabetic(20); // expect-finding: java.insecure-random
  }
  // Not a security token: NLP tokenizer / token-list names.
  String tokenizerLabel() {
    return RandomStringUtils.randomAlphabetic(5);
  }
  int sampleTokens(java.util.List<String> tokens) {
    return new java.util.Random().nextInt(tokens.size());
  }
}
