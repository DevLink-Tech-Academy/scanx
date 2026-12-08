function fromHash() {
  document.getElementById("out")!.outerHTML = location.hash; // expect-finding: js.xss-dom covers: DOM
}
function write() {
  document.write(location.search); // expect-finding: js.xss-dom
}
function adjacent(el: any) {
  el.insertAdjacentHTML("beforeend", document.referrer); // expect-finding: js.xss-dom
}
function jq() {
  $("#out").html(window.name); // expect-finding: js.xss-dom covers: jQuery
}
function onMessage(event: any) {
  document.body.insertAdjacentHTML("afterbegin", event.data); // expect-finding: js.xss-dom
}
// Hardened: sanitized, or text-only APIs.
function purified(el: any) {
  el.insertAdjacentHTML("beforeend", DOMPurify.sanitize(location.hash));
}
function textOnly(el: any) {
  el.textContent = location.hash;
}
