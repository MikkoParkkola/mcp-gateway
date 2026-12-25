"""What a gateway's memory is made of, from start to a minute idle. Throwaway, grades nothing.

probe.py smaps NAME=BINARY[,nocap]...   three passes each, in turn; the middle value of each cell
probe.py heap BINARY OUT                one pass under heaptrack, killed after the warm-up
probe.py snap PID                       (as root) one snapshot as JSON; used by the first
"""
import http.client
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve()
WORKLOAD = HERE.parents[1] / "benchmarks" / "workload"
PORT, PASSES = 29470, 3
CALL = {"name": "gateway_invoke",
        "arguments": {"server": "workload", "tool": "workload_probe", "arguments": {"case_reference": "042"}}}


def snap(pid):
    """Resident kB by kind. A thread's stack is the mapping its stack pointer is in."""
    pointers = []
    for task in pathlib.Path(f"/proc/{pid}/task").iterdir():
        words = (task / "syscall").read_text().split()
        if len(words) >= 3:  # "running" has no pointer; the caller waits for an idle gateway
            pointers.append(int(words[-2], 16))
    program = os.readlink(f"/proc/{pid}/exe")
    kinds, big, kind = {}, [], None
    for line in pathlib.Path(f"/proc/{pid}/smaps").read_text().splitlines():
        head = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", line)
        if head:
            low, high, name = int(head[1], 16), int(head[2], 16), head[4]
            if name == program:
                kind = "program file"
            elif name.startswith("/"):
                kind = "libraries"
            elif name == "[stack]" or any(low <= p < high for p in pointers):
                kind = "stacks"
            else:
                kind = "heap"
            big.append([f"{kind} {name} {head[3]} {(high - low) // 1024} kB wide", 0])
            continue
        field, _, rest = line.partition(":")
        if field in ("Rss", "Anonymous", "AnonHugePages", "Private_Dirty", "LazyFree"):
            size = int(rest.split()[0])
            cell = f"{kind}: {'resident' if field == 'Rss' else field}"
            kinds[cell] = kinds.get(cell, 0) + size
            kinds[f"all: {'resident' if field == 'Rss' else field}"] = kinds.get(f"all: {'resident' if field == 'Rss' else field}", 0) + size
            if field == "Rss":
                big[-1][1] = size
    kinds["threads"] = len(pointers) * 1024
    print(json.dumps({"kinds": kinds, "big": sorted(big, key=lambda b: -b[1])[:12]}))


class Gateway:
    def __init__(self, command, capabilities=True, settings=None, rate=None):
        self.home = pathlib.Path(tempfile.mkdtemp())
        config = self.home / "gateway.yaml"
        text = (WORKLOAD / "gateway.workload.yaml").read_text()
        text = text.replace("${WORKLOAD_FIXTURE}", str(WORKLOAD / "mcp_backend.py"))
        if rate:
            assert text.count("requests_per_second: 500") == text.count("burst_size: 500") == 1
            text = text.replace("requests_per_second: 500", f"requests_per_second: {rate}").replace(
                "burst_size: 500", f"burst_size: {rate}")
        config.write_text(text if capabilities else text + "\ncapabilities:\n  enabled: false\n")
        config.chmod(0o600)
        self.log = open(self.home / "log", "w+")
        self.process = subprocess.Popen([*command, "--config", str(config), "--port", str(PORT)], cwd=self.home,
                                        env={**os.environ, "HOME": str(self.home), "RUST_LOG": "error", "DO_NOT_TRACK": "1", **(settings or {})},
                                        stdout=self.log, stderr=self.log)
        began = time.perf_counter()
        self.http, self.seq = None, 0
        for _ in range(12000):
            try:
                probe = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
                probe.request("GET", "/health")
                if probe.getresponse().status == 200:
                    self.ready_ms = (time.perf_counter() - began) * 1000
                    break
            except OSError:
                pass
            if self.process.poll() is not None:
                break
            time.sleep(0.005)
        else:
            self.fail("never healthy")
        if self.process.poll() is not None:
            self.fail("ended early")
        self.http = http.client.HTTPConnection("127.0.0.1", PORT, timeout=120)

    def fail(self, why):
        self.log.flush()
        raise SystemExit(f"void: {why}\n{(self.home / 'log').read_text()[-3000:]}")

    def rpc(self, method, params, want):
        self.seq += 1
        self.http.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params}),
                          {"Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"})
        answer = self.http.getresponse()
        data = answer.read()
        if answer.status != 200 or want not in data:
            self.fail(f"{method}: HTTP {answer.status} {data[:300]!r}")

    def greet(self):
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "startup-probe", "version": "1"}}, b'"serverInfo"')
        self.rpc("tools/list", {}, b'"gateway_invoke"')

    def call(self):
        self.rpc("tools/call", CALL, b"WORKLOAD_OK case=042 bundle=deterministic")

    def memory(self):
        shot = subprocess.run(["sudo", sys.executable, "-B", str(HERE), "snap", str(self.process.pid)],
                              capture_output=True, text=True, check=True)
        return json.loads(shot.stdout)


def one_pass(binary, capabilities):
    gateway, shots = Gateway([binary], capabilities), {}
    try:
        shots["ready"] = gateway.memory()
        gateway.greet()
        gateway.call()
        shots["first call"] = gateway.memory()
        for _ in range(20):
            gateway.call()
        shots["after 20 calls"] = gateway.memory()
        time.sleep(60)
        shots["a minute idle"] = gateway.memory()
    finally:
        gateway.process.terminate()
        gateway.process.wait(30)
    return shots


def smaps(arms):
    results = {name: [] for name, _ in arms}
    for i in range(PASSES):
        for k in range(len(arms)):
            name, how = arms[(i + k) % len(arms)]
            binary, *options = how.split(",")
            results[name].append(one_pass(binary, "nocap" not in options))
    for name, passes in results.items():
        for moment in passes[0]:
            cells = sorted({c for p in passes for c in p[moment]["kinds"]})
            for cell in cells:
                values = [p[moment]["kinds"].get(cell, 0) / 1024 for p in passes]
                print(f"SMAPS {name:12} | {moment:14} | {cell:28} | {statistics.median(values):7.1f} MiB "
                      f"[{min(values):.1f}..{max(values):.1f}]")
        for moment in ("ready", "a minute idle"):
            for what, size in passes[-1][moment]["big"]:
                print(f"BIG {name:12} | {moment:14} | {size / 1024:7.1f} MiB | {what}")


def heap(binary, out):
    gateway = Gateway(["heaptrack", "-o", out, binary])
    gateway.greet()
    for _ in range(21):
        gateway.call()
    time.sleep(5)
    # Killed, not stopped: what is live now must show as never freed.
    pid = subprocess.run(["pgrep", "-n", "-x", pathlib.Path(binary).name[:15]], capture_output=True, text=True, check=True).stdout.split()[0]
    print("profiled build:", json.dumps(json.loads(subprocess.run(
        ["sudo", sys.executable, "-B", str(HERE), "snap", pid], capture_output=True, text=True, check=True).stdout)["kinds"]))
    subprocess.run(["kill", "-KILL", pid], check=True)
    gateway.process.wait(300)


if __name__ == "__main__":
    what, *rest = sys.argv[1:]
    if what == "snap":
        snap(int(rest[0]))
    elif what == "smaps":
        smaps([arm.split("=", 1) for arm in rest])
    elif what == "heap":
        heap(*rest)
    else:
        sys.exit(__doc__)
