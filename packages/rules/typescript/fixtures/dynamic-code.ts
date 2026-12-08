function run(body: string) {
  const f = new Function(body); // expect-finding: js.dynamic-code covers: Function constructor
  return f;
}

function runTimer(code: string) {
  setTimeout("code()", 5); // expect-finding: js.dynamic-code covers: setTimeout / setInterval string
}

function safeTimer(f: () => void) {
  setTimeout(() => f(), 5);
}

function runInterval(code: string) {
  setInterval("code()", 5); // expect-finding: js.dynamic-code
}

function safeInterval(f: () => void) {
  setInterval(() => f(), 5);
}
