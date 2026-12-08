const email = /^([a-zA-Z0-9]+)*@example\.com$/; // expect-finding: js.redos covers: regex literal
const words = new RegExp("(\\w+\\s?)+$"); // expect-finding: js.redos covers: RegExp
const g = /(a+)+b/g; // expect-finding: js.redos
// Hardened: no nested quantifier.
const safe = /^[a-zA-Z0-9]+@example\.com$/;
const safe2 = new RegExp("^\\w+$");
const built = new RegExp("^(?:[^" + wordChars + "]|x)+", "g"); // a concatenation, not one literal
declare const wordChars: string;
