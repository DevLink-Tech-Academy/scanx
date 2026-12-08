// Depth parity (phase 2): React's raw-HTML escape hatch with DOM-controlled data.
function FromHash() {
  return <div dangerouslySetInnerHTML={{ __html: location.hash }} />; // expect-finding: js.xss-dom expect-finding: js.autoescape-disabled covers: React
}
function FromName() {
  const html = window.name;
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // expect-finding: js.xss-dom expect-finding: js.autoescape-disabled covers: React
}
// Hardened: sanitized before it reaches __html (autoescape-disabled still notes the bypass).
function Purified() {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(location.hash) }} />; // expect-finding: js.autoescape-disabled
}
// Hardened: React escapes children.
function Escaped() {
  return <div>{location.hash}</div>;
}
