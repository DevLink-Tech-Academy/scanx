function run(input: string) {
  eval(input); // expect-finding: js.eval-injection covers: eval
}

function safe(input: string) {
  JSON.parse(input);
}
