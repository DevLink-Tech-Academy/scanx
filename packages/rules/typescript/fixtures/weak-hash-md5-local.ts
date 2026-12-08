// Depth parity (phase 4): a local helper named md5 (no import of the md5
// npm package in this file) is not the md5 package — stays clean.
function md5(value: string): string {
  return value.split("").reverse().join("");
}
export function label(name: string) {
  return md5(name);
}
