function Comment(props: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: props.html }} />; // expect-finding: js.autoescape-disabled covers: React
}
// Hardened: React escapes children.
function CommentSafe(props: { text: string }) {
  return <div>{props.text}</div>;
}
// Depth parity (phase 5): a Handlebars helper marks non-constant markup as safe.
function boldHelper(text: string) {
  return new Handlebars.SafeString("<b>" + text + "</b>"); // expect-finding: js.autoescape-disabled covers: Handlebars
}
// Hardened: constant markup, or the argument escaped first.
function hrHelper() {
  return new Handlebars.SafeString("<hr/>");
}
function escapedHelper(text: string) {
  return new Handlebars.SafeString("<b>" + Handlebars.escapeExpression(text) + "</b>");
}
