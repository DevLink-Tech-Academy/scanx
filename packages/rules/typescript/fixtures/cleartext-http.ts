import axios from "axios";
async function remote() {
  await fetch("http://api.example.com/items"); // expect-finding: js.cleartext-http covers: fetch
  await axios.get("http://api.example.com/users"); // expect-finding: js.cleartext-http covers: axios
}
function remoteNode(got: any, http: any) {
  http.get("http://api.example.com/status", () => {}); // expect-finding: js.cleartext-http covers: node:http
  return got("http://api.example.com/orders"); // expect-finding: js.cleartext-http covers: got
}
// Hardened: TLS, or loopback.
async function remoteTls() {
  await fetch("https://api.example.com/items");
  await fetch("http://localhost:3000/health");
}

// Safe: cloud metadata endpoints and the Android emulator host alias.
async function metadata() {
  await fetch("http://169.254.169.254/latest/meta-data/");
  await fetch("http://metadata.google.internal/computeMetadata/v1/");
  await fetch("http://10.0.2.2:8080/api");
}
