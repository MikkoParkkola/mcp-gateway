# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Throwaway: entries written and read through /usr/bin/security, in the login
keychain of a GitHub-hosted runner, which is wiped after the job. Own entry
names and made-up values only; lists no other entry."""
import base64
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    sys.exit("runs on a GitHub-hosted runner only")

SRC = os.path.dirname(os.path.abspath(__file__))
os.chdir(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
SEC = "/usr/bin/security"
P = "mcp-gateway-measure-d"
used = set()


def run(program, args, stdin=b"", limit=20, env=None):
    """Exit code ("no answer" after `limit` seconds), stdout, stderr, seconds."""
    start = time.monotonic()
    child = subprocess.Popen([program, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=env, start_new_session=True)
    try:
        out, err = child.communicate(stdin, timeout=limit)
        code = child.returncode
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, 9)  # the caller and the `security` it started
        out, err = child.communicate()
        code = "no answer"
    return code, out, err, time.monotonic() - start


def quoted(value):
    return b'"' + value.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'


def line(name, value, extra=b"", keychain=b""):
    used.add(name)
    return b"add-generic-password -a mcp-gateway " + extra + b"-s " + name.encode() + b" -w " + quoted(value) + keychain + b"\n"


def write(name, value, program=SEC, extra=b""):
    return run(program, ["-i"], line(name, value, extra))


def read(name, program=SEC, limit=20):
    return run(program, ["find-generic-password", "-a", "mcp-gateway", "-s", name, "-w"], limit=limit)


def delete(name, program=SEC):
    return run(program, ["delete-generic-password", "-a", "mcp-gateway", "-s", name])


def agents():
    return run("/usr/bin/pgrep", ["-x", "SecurityAgent"])[1].decode().split()


def says(result):
    code, out, err, took = result
    return f"exit {code}, {took * 1000:.0f} ms, stderr {err.decode('utf-8', 'replace').strip()[:160]!r}"


def callers():
    print("--- 1: callers")
    name, value = f"{P}-main", b"measured-value"
    print("write by build 1:", says(write(name, value, "./call1")))
    for who in ("call1", "resigned", "call2"):
        got = read(name, "./" + who)
        print(f"read by {who}: same value {got[1] == value + b'\n'},", says(got))
    shutil.copy("call1", "app")
    write(f"{P}-app", value, "./app")
    for new in ("call2", "call3"):
        shutil.copy(new, "next")
        os.replace("next", "app")
        got = read(f"{P}-app", "./app")
        print(f"same path replaced by {new}: same value {got[1] == value + b'\n'},", says(got))
    print("second write, same name:", says(write(name, b"other", "./call2")))
    print("  value after it is the first one:", read(name)[1] == value + b"\n")
    print("replace (-U) by build 2:", says(write(name, b"replaced", "./call2", b"-U ")))
    print("  new value read by build 1:", read(name, "./call1")[1] == b"replaced\n")
    print("delete by build 2:", says(delete(name, "./call2")))
    print("  read afterwards:", says(read(name)))


def values():
    print("--- 2: values (made up)")
    cases = {
        "plain": b"measured-value", "double quote": b'a"b', "single quote": b"a'b", "backslash": b"a\\b\\",
        "spaces": b" a  b ", "leading dash": b"-a", "dash only": b"-", "newline at end": b"ab\n", "newline inside": b"a\nb",
        "carriage return": b"a\rb", "tab": b"a\tb", "non-ASCII": "häß€".encode(), "looks like hex": b"68c3a4",
        "starts with #": b"#a", "dollar and backtick": b"$HOME`x`",
    }
    for number, (what, value) in enumerate(cases.items()):
        name = f"{P}-value{number}"
        wrote = write(name, value)
        got = read(name)
        shown = "same" if got[1] == value + b"\n" else "HEX" if got[1].strip() == value.hex().encode() else f"OTHER {got[1][:60]!r}"
        print(f"{what}: write exit {wrote[0]}, read {shown}, stderr {wrote[2][:100]!r}")
        coded = f"{name}-64"
        write(coded, base64.b64encode(value))
        print(f"  as base64: comes back {base64.b64decode(read(coded)[1] or b'') == value}")


def limits():
    print("--- 3: size limit")
    for length in (len(P) + 10, 128):
        for what, make in (
            ("plain value", lambda n: b"x" * n),
            ("base64 of value", lambda n: base64.b64encode(b"x" * n)),
        ):
            name = f"{P}-{what[0]}-{length}-".ljust(length, "n")

            def kept(n):
                delete(name)
                value = make(n)
                wrote = write(name, value)
                return wrote[0] == 0 and read(name)[1] == value + b"\n"

            low, high = 1, 8192
            if not kept(low) or kept(high):
                print(f"{what}, name of {length}: no limit between {low} and {high}")
                continue
            while high - low > 1:
                middle = (low + high) // 2
                low, high = (middle, high) if kept(middle) else (low, middle)
            for n in (low, high, high + 1, high + 500, 65535):
                delete(name)
                value = make(n)
                sent = line(name, value)
                wrote = write(name, value)
                got = read(name)
                leaked = b"xxxxxxxx" in wrote[1] + wrote[2] or value[:8] in wrote[1] + wrote[2]
                print(f"{what}, name of {length}: {n} bytes, line {len(sent)}: write exit {wrote[0]}, "
                      f"value back {'same' if got[1] == value + b'\n' else 'none' if got[0] else f'CUT to {len(got[1]) - 1}'}, "
                      f"value shown in output {leaked}")


def dialogs():
    print("--- 4: dialogs")
    print("SecurityAgent before:", agents())
    old = f"{P}-old"
    used.add(old)
    print("old-style write by a program:", run("./probe1", ["-", "write", old])[1].decode().strip())
    for limit in (2, 15):
        print(f"security reads it, bound {limit} s:", says(read(old, limit=limit)), "SecurityAgent:", agents())
        time.sleep(1)
        print("  one second after the end, SecurityAgent:", agents())
    print("step 1, delete:", says(delete(old)))
    print("step 2, terminal question:", says(run("/usr/bin/expect", [f"{SRC}/prompt.exp", old])))
    got = read(old, "./call2")
    print("  read by build 2: same value", got[1] == b"measured-value\n", says(got))

    kc = os.path.abspath("measure.keychain-db")
    run(SEC, ["create-keychain", "-p", "throwaway", kc])
    run(SEC, ["unlock-keychain", "-p", "throwaway", kc])
    end = b' "' + kc.encode() + b'"'
    run(SEC, ["-i"], line("t", b"measured-value", keychain=end))
    used.discard("t")
    find = ["find-generic-password", "-a", "mcp-gateway", "-s", "t", "-w", kc]
    print("temporary keychain, unlocked, read:", says(run(SEC, find)))
    print("  our own call, prompts off:", run("./probe1", [kc, "read", "t"])[1].decode().strip())
    print("lock:", says(run(SEC, ["lock-keychain", kc])))
    for action in ("exists", "read", "delete"):
        print(f"locked, our own {action}, prompts off:", run("./probe1", [kc, action, "t"])[1].decode().strip())
    for limit in (2, 15):
        print(f"locked, security reads, bound {limit} s:", says(run(SEC, find, limit=limit)), "SecurityAgent:", agents())
        new = line("t2", b"measured-value", keychain=end)
        used.discard("t2")
        print(f"locked, security writes, bound {limit} s:", says(run(SEC, ["-i"], new, limit)), "SecurityAgent:", agents())
    time.sleep(1)
    print("afterwards, SecurityAgent:", agents(), "security children:", run("/usr/bin/pgrep", ["-x", "security"])[1].split())
    got = read(old, "./call2")
    print("login keychain still answers: same value", got[1] == b"measured-value\n", says(got))
    print("remove temporary keychain:", says(run(SEC, ["delete-keychain", kc])))


def gate():
    print("--- 6: can the child be kept from asking?")
    value = b"measured-value"
    ours, old, marked = f"{P}-ours", f"{P}-old", f"{P}-marked"
    used.update((ours, old, marked))
    probe = lambda *args: run("./probe1", args)[1].decode().strip()
    own = {**os.environ, "OWN_SESSION": "1"}

    def quiet(args, stdin=b"", limit=8):
        """The same call from a security session without a screen."""
        return run("./call2", args, stdin, limit, own)

    find = lambda name, *kc: ["find-generic-password", "-a", "mcp-gateway", "-s", name, "-w", *kc]
    print("SecurityAgent before:", agents())
    print("own session, write:", says(quiet(["-i"], line(ours, value))))
    got = quiet(find(ours))
    print("own session, read it: same value", got[1] == value + b"\n", says(got))
    got = read(ours, "./call1")
    print("normal session, read it: same value", got[1] == value + b"\n", says(got))
    print("own session, write a taken name:", says(quiet(["-i"], line(ours, b"other"))))
    print("own session, read a missing name:", says(quiet(find(f"{P}-never"))))
    print("old-style write by a program:", probe("-", "write", old))
    print("own session, read the OLD entry:", says(quiet(find(old))), "SecurityAgent:", agents())
    print("own session, delete the old entry:", says(quiet(["delete-generic-password", "-a", "mcp-gateway", "-s", old])))
    print("own session, read after deleting:", says(quiet(find(old))))

    print("--- 7: telling the cases apart without asking for a secret")
    print("old-style write by a program:", probe("-", "write", old))
    print("write with a comment:", says(write(marked, value, extra=b"-j mcp-gateway-2 ")))
    for name in (old, ours, marked):
        print(f"{name}:", probe("-", "comment", name))
    print("login keychain:", probe("-", "status", "x"))

    print("--- 8: a locked keychain (temporary)")
    kc = os.path.abspath("measure.keychain-db")
    run(SEC, ["create-keychain", "-p", "throwaway", kc])
    run(SEC, ["unlock-keychain", "-p", "throwaway", kc])
    end = b' "' + kc.encode() + b'"'

    def put(name):
        text = line(name, value, keychain=end)
        used.discard(name)
        return text

    run(SEC, ["-i"], put("t"))
    print("unlocked:", probe(kc, "status", "x"), "| read:", says(run(SEC, find("t", kc))))
    print("unlocked, own session, read:", says(quiet(find("t", kc))))
    run(SEC, ["lock-keychain", kc])
    print("locked:", probe(kc, "status", "x"), "|", probe(kc, "exists", "t"), "|", probe(kc, "read", "t"))
    print("locked, own session, read:", says(quiet(find("t", kc))), "SecurityAgent:", agents())
    print("locked, own session, write:", says(quiet(["-i"], put("t2"))), "SecurityAgent:", agents())
    print("still locked:", probe(kc, "status", "x"))
    print("locked, normal session, read:", says(run(SEC, find("t", kc), limit=8)), "SecurityAgent:", agents())
    print("locked, normal session, write:", says(run(SEC, ["-i"], put("t3"), 2)), "SecurityAgent:", agents())
    time.sleep(1)
    run(SEC, ["unlock-keychain", "-p", "throwaway", kc])
    for name in ("t", "t2", "t3"):
        print(f"after unlocking, {name}:", probe(kc, "exists", name))
    time.sleep(5)
    print("five seconds later, the killed write:", probe(kc, "exists", "t3"))
    print("normal session, OLD entry:", says(read(old, limit=8)), "SecurityAgent:", agents())
    print("security children left:", run("/usr/bin/pgrep", ["-x", "security"])[1].split())
    run(SEC, ["delete-keychain", kc])
    took = [quiet(find(ours))[3] * 1000 for _ in range(30)]
    print(f"own session, 30 reads: median {statistics.median(took):.0f} ms, slowest {max(took):.0f} ms")


def timing():
    print("--- 5: time per read")
    took = [read(f"{P}-old", "./call2")[3] * 1000 for _ in range(30)]
    print(f"30 reads: median {statistics.median(took):.0f} ms, slowest {max(took):.0f} ms")


for n in (1, 2, 3):
    subprocess.run(["clang", f"-DBUILD={n}", "-o", f"call{n}", f"{SRC}/caller.c",
                    "-framework", "Security"], check=True)
subprocess.run(["clang", "-DBUILD=1", "-o", "probe1", f"{SRC}/probe.c", "-framework", "Security",
                "-framework", "CoreFoundation"], check=True)
shutil.copy("call1", "resigned")
subprocess.run(["codesign", "-f", "-s", "-", "-i", "other-build", "resigned"], check=True)
try:
    for step in (gate,):
        try:
            step()
        except Exception as error:  # the later steps still answer their questions
            print(f"{step.__name__} STOPPED: {type(error).__name__}: {error}")
finally:
    for name in sorted(used):
        delete(name)
    left = [name for name in sorted(used) if read(name, limit=5)[0] != 44]
    print(f"cleanup: {len(used)} names used, still there: {left}")
