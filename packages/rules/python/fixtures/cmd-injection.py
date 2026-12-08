from flask import request
import os
import subprocess
import shlex


def cmd_injection_vulnerable():
    cmd = request.args.get("cmd")
    os.system(cmd)  # expect-finding: py.cmd-injection covers: os.system


def cmd_injection_vulnerable_subprocess():
    cmd = request.form["cmd"]
    subprocess.run(cmd, shell=True)  # expect-finding: py.cmd-injection covers: subprocess


# Hardened: shlex.quote() sanitizes the value before it reaches the sink.
def cmd_injection_safe():
    cmd = request.args.get("cmd")
    os.system(shlex.quote(cmd))


# Hardened: the command is a fixed literal, so no user-controlled value ever
# reaches the $DATA position.
def cmd_injection_safe_literal():
    subprocess.call(["ls", "-l"])


# subprocess.Popen sink (Plan 6, Task 6, PyGoat ground-truthing): a distinct
# sink shape from the call/run pair above. Added because PyGoat's cmd_lab and
# mitre_lab_17_api flows reach this exact shape, both with shell=True (see
# validate-live.mjs's PyGoat near-miss table) — the trailing `...` covers
# Popen's shell=True/stdout=/stderr= keyword arguments the same way
# subprocess.run($DATA, ...) covers run()'s.
def cmd_injection_vulnerable_popen():
    cmd = request.form["cmd"]
    subprocess.Popen(cmd, shell=True)  # expect-finding: py.cmd-injection


# Hardened: the argument is a fixed, constant list (no shell string built from
# user input at all), so no user-controlled value reaches Popen's $DATA
# position — silent by taint, not by shell=True.
def cmd_injection_safe_popen_literal():
    subprocess.Popen(["ls", "-l"])

# Depth phase 1: os.popen, os.exec* / os.spawn*, asyncio subprocess, pexpect.
def cmd_injection_popen():
    host = request.args.get("host")
    return os.popen("ping -c 1 " + host).read()  # expect-finding: py.cmd-injection covers: os.popen


# Hardened: constant command.
def cmd_injection_popen_safe():
    return os.popen("uptime").read()


def cmd_injection_execv():
    prog = request.args.get("prog")
    os.execv(prog, [prog])  # expect-finding: py.cmd-injection covers: os.exec* / os.spawn*


def cmd_injection_execlp_argv():
    target = request.form["target"]
    os.execlp("ping", "ping", "-c", "1", target)  # expect-finding: py.cmd-injection covers: os.exec* / os.spawn*


def cmd_injection_spawnv():
    prog = request.args.get("prog")
    os.spawnv(os.P_WAIT, prog, [prog])  # expect-finding: py.cmd-injection covers: os.exec* / os.spawn*


# Hardened: fixed program and argv.
def cmd_injection_exec_safe():
    os.spawnl(os.P_WAIT, "/bin/ls", "ls", "-l")
    os.execv("/bin/ls", ["ls", "-l"])


async def cmd_injection_asyncio_shell():
    import asyncio
    cmd = request.args.get("cmd")
    proc = await asyncio.create_subprocess_shell(cmd)  # expect-finding: py.cmd-injection covers: asyncio subprocess
    return await proc.wait()


async def cmd_injection_asyncio_exec():
    import asyncio
    prog = request.args.get("prog")
    proc = await asyncio.create_subprocess_exec(prog, "--version")  # expect-finding: py.cmd-injection covers: asyncio subprocess
    return await proc.wait()


# Hardened: fixed program; quoted shell argument.
async def cmd_injection_asyncio_safe():
    import asyncio
    await asyncio.create_subprocess_exec("ls", "-l")
    await asyncio.create_subprocess_shell("ls " + shlex.quote(request.args.get("dir")))


def cmd_injection_pexpect_spawn():
    import pexpect
    host = request.args.get("host")
    child = pexpect.spawn("ssh " + host)  # expect-finding: py.cmd-injection covers: pexpect
    return child


def cmd_injection_pexpect_run():
    import pexpect
    return pexpect.run(request.form["cmd"])  # expect-finding: py.cmd-injection covers: pexpect


# Hardened: constant command.
def cmd_injection_pexpect_safe():
    import pexpect
    return pexpect.run("uptime")
