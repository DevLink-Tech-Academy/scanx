<?php
// Vulnerable: user-controlled command reaches system() unsanitized.
function cmdInjectionVulnerable() {
    $cmd = $_GET['c'];
    system($cmd); // expect-finding: php.cmd-injection covers: system
}

// Depth: the other program-execution functions.
function cmdInjectionShellExec() {
    return shell_exec("ls " . $_GET['dir']); // expect-finding: php.cmd-injection covers: exec / shell_exec / passthru
}
function cmdInjectionSafeShellExec() {
    return shell_exec("ls " . escapeshellarg($_GET['dir']));
}

// Hardened: the tainted value is escaped before it reaches the sink.
function cmdInjectionSafe() {
    $cmd = $_GET['c'];
    system(escapeshellcmd($cmd));
}

// Phase 1 depth: proc_open / popen with a request-built command.
function cmdInjectionPopen() {
    return popen("tar czf /tmp/a.tgz " . $_GET['dir'], "r"); // expect-finding: php.cmd-injection covers: proc_open / popen
}
function cmdInjectionProcOpen() {
    return proc_open("convert " . $_POST['file'] . " out.png", [], $pipes); // expect-finding: php.cmd-injection covers: proc_open / popen
}
function cmdInjectionSafePopen() {
    return popen("tar czf /tmp/a.tgz " . escapeshellarg($_GET['dir']), "r");
}
function cmdInjectionSafeProcOpen() {
    return proc_open("convert in.png out.png", [], $pipes);
}

// Phase 1 depth: the backtick (shell_exec) operator.
function cmdInjectionBacktick() {
    $dir = $_GET['dir'];
    return `ls -la $dir`; // expect-finding: php.cmd-injection covers: backtick operator
}
function cmdInjectionSafeBacktick() {
    $dir = escapeshellarg($_GET['dir']);
    return `ls -la $dir`;
}
function cmdInjectionConstBacktick() {
    return `uptime`;
}

// Phase 1 depth: Symfony Process.
function cmdInjectionSymfonyShell($request) {
    return Process::fromShellCommandline("grep " . $request->get('q') . " /var/log/app.log"); // expect-finding: php.cmd-injection covers: Symfony Process
}
function cmdInjectionSymfonyArgv($request) {
    $process = new Process([$request->get('tool'), '--version']); // expect-finding: php.cmd-injection covers: Symfony Process
    return $process->run();
}
function cmdInjectionSymfonySafe($request) {
    $process = Process::fromShellCommandline('grep "$PATTERN" /var/log/app.log');
    return $process->run(null, ['PATTERN' => $request->get('q')]);
}
function cmdInjectionSymfonyArgvSafe() {
    $process = new Process(['git', 'status']);
    return $process->run();
}

// Phase 1 depth: Laravel Process facade.
function cmdInjectionLaravelRun($request) {
    return Process::run('git log --author=' . $request->input('author')); // expect-finding: php.cmd-injection covers: Laravel Process
}
function cmdInjectionLaravelStart($request) {
    return Process::start('tail -f ' . $request->input('log')); // expect-finding: php.cmd-injection covers: Laravel Process
}
function cmdInjectionLaravelSafe($request) {
    return Process::run('git log --author=' . escapeshellarg($request->input('author')));
}
