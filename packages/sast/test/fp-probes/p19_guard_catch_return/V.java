class V { enum Kind { A, B } void validate(String k) { try { Kind.valueOf(k); } catch (IllegalArgumentException e) { return; } } }
