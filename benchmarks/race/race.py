#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Races MCP gateways: same machine, same tool server, one at a time.

    python3 benchmarks/race/race.py --binary target/release/mcp-gateway

See README.md in this folder for what is measured and how to read it.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import contenders as field_of
from contenders import TOOL_URL, Contender, Route

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TICKS = os.sysconf("SC_CLK_TCK")


def shell(*command: str, check: bool = True) -> str:
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command[:6])}: {done.stderr.strip()[-400:]}")
    return done.stdout.strip()


def own_authorities() -> list[str]:
    """This machine's certificate bundle, where it names one: some gateways fetch a price list as they start."""
    bundle = os.environ.get("SSL_CERT_FILE")
    return ["-v", f"{bundle}:/race-ca.crt:ro", "-e", "SSL_CERT_FILE=/race-ca.crt"] if bundle else []


class Running:
    """A started gateway. Its containers are removed however the round ends."""

    def __init__(self, contender: Contender, prefix: str) -> None:
        self.contender = contender
        self.prefix = prefix
        self.folder = Path(tempfile.mkdtemp(prefix="gateway-race-"))
        self.names: list[str] = []

    def __enter__(self) -> "Running":
        for number, command in enumerate(self.contender.start(self.contender, self.folder)):
            name = f"{self.prefix}-{number}"
            shell("docker", "rm", "-f", name, check=False)
            self.names.append(name)
            shell("docker", "run", "-d", "--name", name, "--network", "host", *own_authorities(), *command)
        return self

    def __exit__(self, *_problem: object) -> None:
        for name in self.names:
            shell("docker", "rm", "-f", name, check=False)
        shutil.rmtree(self.folder, ignore_errors=True)

    def processes(self) -> list[int]:
        found = []
        for name in self.names:
            rows = shell("docker", "top", name, "-eo", "pid", check=False).splitlines()[1:]
            found += [int(row) for row in rows if row.strip().isdigit()]
        # A gateway that runs the tool server itself is not charged for it.
        return [pid for pid in found if program(pid) != "gateway-race"]

    def last_words(self) -> str:
        shown = [subprocess.run(["docker", "logs", "--tail", "15", name], capture_output=True, text=True,
                                check=False) for name in self.names]
        return "\n".join(one.stdout + one.stderr for one in shown)[-1500:]


def program(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError:
        return ""


def tool_image(load_tool: str) -> None:
    """Puts the tool server in an image of its own."""
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(load_tool, Path(folder) / "gateway-race")
        Path(folder, "Dockerfile").write_text(
            f'FROM {field_of.BASE_IMAGE}\nCOPY gateway-race /gateway-race\n'
            'ENTRYPOINT ["/gateway-race", "tool", "--stdio", "yes"]\n')
        shell("docker", "build", "-q", "-t", field_of.TOOL_IMAGE, folder)


def cpu_seconds(processes: list[int]) -> float:
    """Processor time, user and system, these processes have used."""
    total = 0
    for pid in processes:
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
        except OSError:
            continue
        total += int(fields[11]) + int(fields[12])
    return total / TICKS


def memory_mb(processes: list[int]) -> float:
    """Resident memory; pages shared between them are counted once (PSS)."""
    total = 0
    for pid in processes:
        try:
            rows = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
        except OSError:
            continue
        total += sum(int(row.split()[1]) for row in rows if row.startswith("Pss:"))
    return total / 1024


class Race:
    """The settings of one race and the numbers it collects."""

    def __init__(self, options: argparse.Namespace) -> None:
        self.options = options
        self.load_tool = Path(options.load_tool)
        self.serial = 0
        self.rows: list[dict] = []
        self.failures: dict[str, str] = {}

    def load(self, url: str, route: Route, conns: int, seconds: float) -> dict:
        command = [str(self.load_tool), "load", "--url", url, "--conns", str(conns), "--seconds", str(seconds),
                   "--warmup", str(self.options.warmup), "--name-format", route.name_format,
                   "--first-serial", str(self.serial)]
        if route.via_invoke:
            command += ["--via-invoke", route.via_invoke]
        for header in route.headers:
            command += ["--header", header]
        if self.options.rate:
            command += ["--rate", str(self.options.rate)]
        if self.options.scenario:
            command += ["--scenario", self.options.scenario]
        else:
            command += ["--tool", self.options.tool]
        result = json.loads(shell(*command))
        self.serial = result["last_serial"] + 1
        return result

    def control(self, conns: int) -> dict:
        """The same load straight to the tool: what this machine can do right now."""
        return self.load(TOOL_URL, Route("/mcp"), conns, self.options.seconds)

    def race(self, contender: Contender, round_number: int) -> None:
        with Running(contender, self.options.prefix) as running:
            try:
                contender.after(contender)
                self.wait(contender)
                self.measure(contender, running, round_number)
            except (OSError, RuntimeError) as problem:
                self.failures[contender.name] = f"{problem}\n{running.last_words()}"
                print(f"  {contender.name}: did not run: {str(problem)[:300]}", file=sys.stderr)

    def wait(self, contender: Contender) -> None:
        """Ready means a right answer to a real call, on every route."""
        for route in contender.routes.values():
            def once(route: Route = route) -> None:
                tried = self.load(f"http://127.0.0.1:{contender.port}{route.path}", route, 1, 0.3)
                if not tried["calls"]:
                    raise RuntimeError(f"no right answer yet: {tried['first_problem']}")
            field_of.patiently(once)

    def measure(self, contender: Contender, running: Running, round_number: int) -> None:
        processes = running.processes()
        idle = memory_mb(processes)
        for name, route in contender.routes.items():
            url = f"http://127.0.0.1:{contender.port}{route.path}"
            for conns in self.options.conns:
                control = self.control(conns)
                before = cpu_seconds(processes)
                first = self.serial
                result = self.load(url, route, conns, self.options.seconds)
                # The warm-up's calls cost processor time too, so all are counted.
                spent = (cpu_seconds(processes) - before) * 1e6 / max(1, self.serial - first)
                row = {"gateway": contender.name, "version": contender.version, "route": name,
                       "round": round_number, "conns": conns, "cpu_us_per_call": round(spent, 1),
                       "memory_mb": round(memory_mb(processes), 1), "idle_mb": round(idle, 1),
                       "load_average": os.getloadavg()[0], "result": result, "control": control}
                self.rows.append(row)
                print(f"  {contender.name} {name} x{conns}: {result['calls_per_second']:.0f}/s, "
                      f"p50 {result['p50_us']:.0f} us (straight {control['p50_us']:.0f}), "
                      f"{spent:.0f} us of processor a call, {row['memory_mb']:.0f} MB, "
                      f"{result['wrong'] + result['failed']} wrong", result["first_problem"] or "", file=sys.stderr)


def middle(values: list[float]) -> float:
    return statistics.median(values) if values else float("nan")


def summarise(rows: list[dict]) -> list[dict]:
    """One line per gateway, route and connection count: medians over the rounds."""
    groups: dict[tuple, list[dict]] = {}
    for row in rows:
        groups.setdefault((row["gateway"], row["version"], row["route"], row["conns"]), []).append(row)
    lines = []
    for (gateway, version, route, conns), group in groups.items():
        # A round without one right answer has no times; it is counted as silent.
        answered = [row for row in group if row["result"]["calls"]]
        named = {"gateway": gateway, "version": version, "route": route, "conns": conns,
                 "rounds": len(group), "silent_rounds": len(group) - len(answered),
                 "wrong": sum(row["result"]["wrong"] + row["result"]["failed"] for row in group)}
        if not answered:
            lines.append(named)
            continue

        def over(pick, group: list[dict] = answered) -> float:
            return middle([pick(row) for row in group])

        speeds = [row["result"]["calls_per_second"] for row in group]
        lines.append({
            **named,
            "added_p50_us": round(over(lambda r: r["result"]["p50_us"] - r["control"]["p50_us"]), 1),
            "added_p99_us": round(over(lambda r: r["result"]["p99_us"] - r["control"]["p99_us"]), 1),
            "added_p999_us": round(over(lambda r: r["result"]["p999_us"] - r["control"]["p999_us"]), 1),
            "calls_per_second": round(middle(speeds)),
            "calls_range": [min(speeds), max(speeds)],
            "share_of_straight": round(over(
                lambda r: r["result"]["calls_per_second"] / max(1, r["control"]["calls_per_second"])), 3),
            "cpu_us_per_call": round(over(lambda r: r["cpu_us_per_call"]), 1),
            "memory_mb": round(max(row["memory_mb"] for row in group), 1),
        })
    return sorted(lines, key=lambda line: (line["conns"], line.get("added_p50_us", float("inf"))))


def noise(rows: list[dict]) -> dict:
    """How far the straight-to-tool control moved: differences below this mean nothing."""
    seen: dict[int, list[float]] = {}
    for row in rows:
        seen.setdefault(row["conns"], []).append(row["control"]["calls_per_second"])
    return {str(conns): {"lowest": min(values), "median": middle(values), "highest": max(values)}
            for conns, values in seen.items()}


def table(lines: list[dict]) -> str:
    out = ["| Connections | Gateway | Route | Added, median | Added, 1 in 100 | Calls a second (range) "
           "| Share of straight | Processor a call | Memory | Wrong |", "|" + "---|" * 10]
    for line in lines:
        if "added_p50_us" not in line:
            out.append(f"| {line['conns']} | {line['gateway']} {line['version']} | {line['route']} "
                       f"| no right answer | | | | | | {line['wrong']} |")
            continue
        low, high = line["calls_range"]
        out.append(
            f"| {line['conns']} | {line['gateway']} {line['version']} | {line['route']} "
            f"| {line['added_p50_us']:,.0f} us | {line['added_p99_us']:,.0f} us "
            f"| {line['calls_per_second']:,} ({low:,.0f} to {high:,.0f}) | {line['share_of_straight']:.0%} "
            f"| {line['cpu_us_per_call']:,.0f} us | {line['memory_mb']:,.0f} MB | {line['wrong']} |")
    return "\n".join(out)


def report(race: Race, field: list[Contender]) -> dict:
    processor = next((row.split(":", 1)[1].strip() for row in Path("/proc/cpuinfo").read_text().splitlines()
                      if row.startswith("model name")), platform.processor())
    lines = summarise(race.rows)
    return {
        "machine": {"processor": processor, "cores": os.cpu_count(), "kernel": platform.release()},
        "options": {key: value for key, value in vars(race.options).items()
                    if key in ("rounds", "seconds", "warmup", "conns", "rate", "tool", "scenario")},
        "settings": {one.name: {"version": one.version, "licence": one.licence, "settings": one.settings}
                     for one in field},
        "straight_to_tool_calls_per_second": noise(race.rows),
        "summary": lines, "did_not_run": race.failures, "rounds": race.rows,
    }


def options() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--binary", action="append", default=[], metavar="[NAME=]PATH",
                        help="an mcp-gateway binary to race; repeat it to compare builds")
    parser.add_argument("--against", default="all",
                        help=f"others to race: all, none, or some of {','.join(field_of.OTHERS)}")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--warmup", type=float, default=1)
    parser.add_argument("--conns", type=lambda text: [int(n) for n in text.split(",")], default=[1, 16, 64])
    parser.add_argument("--rate", type=float, default=0, help="calls a second to hold, instead of flat out")
    parser.add_argument("--tool", default="echo", help="echo, or lookup: the same tool, declared read-only")
    parser.add_argument("--scenario", help="a JSON mix of calls; see scenarios/")
    parser.add_argument("--stdio", action="store_true",
                        help="also race mcp-gateway with the tool server over stdio; on when docker is raced")
    parser.add_argument("--load-tool", default=str(ROOT / "target/release/gateway-race"))
    parser.add_argument("--prefix", default="gateway-race", help="container name prefix")
    parser.add_argument("--remove-images", action="store_true", help="delete each other gateway's image after use")
    parser.add_argument("--out", type=Path, help="where to write the JSON report")
    return parser.parse_args()


def main() -> int:
    chosen = options()
    keys = [] if chosen.against == "none" else list(field_of.OTHERS)
    if keys and chosen.against != "all":
        keys = chosen.against.split(",")
    if not Path(chosen.load_tool).exists():
        shell("cargo", "build", "--release", "-p", "gateway-race", "--manifest-path", str(ROOT / "Cargo.toml"))
    if "docker" in keys:
        tool_image(chosen.load_tool)
    stdio_tool = chosen.load_tool if chosen.stdio or "docker" in keys else None
    field = []
    for number, entry in enumerate(chosen.binary):
        name, _, path = entry.rpartition("=")
        version = shell(path, "--version").split()[1]
        field.append(field_of.mcp_gateway(name or "mcp-gateway", path, 29120 + number, version, stdio_tool))
    field += [field_of.OTHERS[key]() for key in keys]
    race = Race(chosen)
    tool = subprocess.Popen([chosen.load_tool, "tool", "--listen", "127.0.0.1:29001"])
    try:
        time.sleep(0.5)
        for number in range(chosen.rounds):
            print(f"round {number + 1} of {chosen.rounds}", file=sys.stderr)
            # Each round starts one place later, so no gateway always runs first.
            turn = number % len(field)
            for contender in field[turn:] + field[:turn]:
                race.race(contender, number + 1)
    finally:
        tool.kill()
        tool.wait()
        if chosen.remove_images:
            for contender in field[len(chosen.binary):]:
                for command in contender.start(contender, Path(tempfile.mkdtemp())):
                    image = next(part for part in command if ":" in part and "/" in part and part[0].isalpha()
                                 and "=" not in part and "//" not in part)
                    shell("docker", "rmi", image, check=False)
    full = report(race, field)
    if chosen.out:
        chosen.out.write_text(json.dumps(full, indent=1) + "\n")
    print(table(full["summary"]))
    print("\nStraight to the tool, calls a second:", json.dumps(full["straight_to_tool_calls_per_second"]))
    for name, problem in race.failures.items():
        print(f"\n{name} did not run: {problem}")
    return 1 if race.failures else 0


if __name__ == "__main__":
    sys.exit(main())
