import { exec } from "child_process";

function run(req: any) {
  const cmd = req.query.cmd;
  exec(cmd); // expect-finding: js.cmd-injection covers: child_process
}

function safe(req: any) {
  const cmd = req.query.cmd;
  exec(shellEscape(cmd));
}

// Depth parity: spawn / spawnSync / execFile with a shell and a built command string.
function spawnShell(req: any) {
  spawn("tar -czf out.tgz " + req.query.dir, { shell: true }); // expect-finding: js.cmd-injection covers: child_process spawn (shell)
}
function spawnSyncShell(req: any) {
  child_process.spawnSync(`grep ${req.query.q} log.txt`, [], { shell: true }); // expect-finding: js.cmd-injection covers: child_process spawn (shell)
}
function execFileShell(req: any) {
  execFile("convert " + req.body.file, [], { shell: "/bin/bash" }, () => {}); // expect-finding: js.cmd-injection covers: child_process spawn (shell)
}
function execSyncOpts(req: any) {
  execSync("ping -c 1 " + req.query.host, { encoding: "utf8" }); // expect-finding: js.cmd-injection covers: child_process spawn (shell)
}
// Hardened: no shell, request data only as an argv element; constant shell command.
function spawnArgv(req: any) {
  spawn("git", ["log", req.query.ref]);
  spawnSync("grep", [req.query.q, "log.txt"], { shell: false });
  spawn("ls -la", { shell: true });
  execSync("uptime", { encoding: "utf8" });
}

// Depth parity: execa's command-string APIs parse the string into program + args.
function execaCmd(req: any) {
  return execaCommand("git log " + req.query.ref); // expect-finding: js.cmd-injection covers: execa
}
function execaCmdSync(req: any) {
  return execaCommandSync(`convert ${req.body.file} out.png`, { shell: true }); // expect-finding: js.cmd-injection covers: execa
}
// Hardened: execa with an argument array.
function execaArgv(req: any) {
  return execa("git", ["log", req.query.ref]);
}

// Depth parity: shelljs runs its string through the system shell.
function shellExec(req: any) {
  shell.exec("rm -rf /tmp/" + req.query.name); // expect-finding: js.cmd-injection covers: shelljs
}
// Hardened: constant command.
function shellConst() {
  shell.exec("npm run build", { silent: true });
}
