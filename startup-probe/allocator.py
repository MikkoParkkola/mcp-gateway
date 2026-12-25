"""Memory of one gateway tree under different allocator settings: allocator.py MIMALLOC_BUILD SYSTEM_BUILD

Seven rounds, each setup first in turn. Throwaway, grades nothing. The limit of
500 calls a second is raised, or 2,000 calls in a row would be refused."""
import pathlib
import re
import statistics
import subprocess
import sys
import time

from probe import Gateway

ROUNDS, CALLS = 7, 2000
SETTINGS = {"as it is": {}, "purge at once": {"MIMALLOC_PURGE_DELAY": "0"},
            "no early commit": {"MIMALLOC_ARENA_EAGER_COMMIT": "0"}, "no huge pages": {"MIMALLOC_ALLOW_THP": "0"}}
MOMENTS = ("ready", "first call", "after 20 calls", f"after {CALLS} calls", "a minute idle")
mimalloc, system = (str(pathlib.Path(a).resolve()) for a in sys.argv[1:3])
arms = {name: (mimalloc, env) for name, env in SETTINGS.items()}
arms["system allocator"] = (system, {})


def faults(pid):
    return int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[7])


def check(name, binary, env):
    """Which allocator a build holds, read from the file and the live process, and that the setting arrived."""
    named = len(re.findall(rb"mimalloc_", pathlib.Path(binary).read_bytes()))
    gateway = Gateway([binary], settings={**env, "MIMALLOC_VERBOSE": "1"})
    try:
        areas = [what for what, _ in gateway.memory()["big"] if "mimalloc" in what]
    finally:
        gateway.process.terminate()
        gateway.process.wait(30)
    log = (gateway.home / "log").read_text()
    seen = re.findall(r"option '(purge_delay|arena_eager_commit|allow_thp)': (\S+)", log)
    print(f"CHECK {name}: {named} times 'mimalloc_' in the file, live areas {areas or 'none'}, options {seen or 'none'}", flush=True)
    if (binary == mimalloc) != bool(named) or (binary == mimalloc) != bool(areas):
        raise SystemExit(f"void: {name} does not hold the allocator it should")
    for key, value in env.items():
        if (key.removeprefix("MIMALLOC_").lower(), value) not in seen:
            raise SystemExit(f"void: {key}={value} did not arrive")


def one_pass(binary, env):
    gateway, shots, numbers = Gateway([binary], settings=env, rate=1000000), {}, {}
    numbers["ready, ms"] = gateway.ready_ms
    try:
        shots["ready"] = gateway.memory()
        gateway.greet()
        gateway.call()
        shots["first call"] = gateway.memory()
        for _ in range(20):
            gateway.call()
        shots["after 20 calls"] = gateway.memory()
        before, began = faults(gateway.process.pid), time.perf_counter()
        for _ in range(CALLS):
            gateway.call()
        numbers["ms a call"] = (time.perf_counter() - began) * 1000 / CALLS
        numbers["minor faults a call"] = (faults(gateway.process.pid) - before) / CALLS
        shots[f"after {CALLS} calls"] = gateway.memory()
        time.sleep(60)
        shots["a minute idle"] = gateway.memory()
    finally:
        gateway.process.terminate()
        gateway.process.wait(30)
    return shots, numbers


def show(name, what, values, unit):
    print(f"RESULT {name:16} | {what:36} | {statistics.median(values):9.2f} [{min(values):.2f}..{max(values):.2f}] {unit}")


for name, (binary, env) in arms.items():
    check(name, binary, env)
passes, order = {name: [] for name in arms}, list(arms)
for i in range(ROUNDS):
    for k in range(len(order)):
        name = order[(i + k) % len(order)]
        passes[name].append(one_pass(*arms[name]))
for name, done in passes.items():
    for number in done[0][1]:
        show(name, number, [numbers[number] for _, numbers in done], "")
    for moment in MOMENTS:
        for cell in ("heap: resident", "heap: AnonHugePages", "all: resident", "all: Private_Dirty"):
            show(name, f"{moment}, {cell}", [shots[moment]["kinds"].get(cell, 0) / 1024 for shots, _ in done], "MiB")
print(subprocess.run(["uname", "-rm"], capture_output=True, text=True, check=True).stdout)
