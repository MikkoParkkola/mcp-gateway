# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The AI client's part in the recording docs/site/demo.gif: this script asks, no AI does.

It starts `mcp-gateway demo`, lists its tools, and twice searches for a tool and calls it. Each answer comes
from the public service. A call is made only to a tool that the search has just found. See demo.tape.
"""
import json
import subprocess
import sys
import time

READ = 2.5  # seconds to read a step; nothing is waited for


def objects(value):
    """Every object in an answer. The gateway puts a tool's answer into a text that holds JSON."""
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            value = json.loads(value)
        except ValueError:
            return
    if isinstance(value, dict):
        yield value
        value = list(value.values())
    for one in value if isinstance(value, list) else []:
        yield from objects(one)


class Demo:
    def __init__(self):
        self.last = 0
        self.program = subprocess.Popen(["mcp-gateway", "demo"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        client = {"name": "recording", "version": "1"}
        self.ask("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": client})
        self.send({"method": "notifications/initialized"})

    def send(self, message):
        self.program.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.program.stdin.flush()

    def ask(self, method, params):
        self.last += 1
        self.send({"id": self.last, "method": method, "params": params})
        for line in self.program.stdout:
            answer = json.loads(line)
            if answer.get("id") == self.last:
                return answer
        sys.exit("The demo ended without an answer.")

    def tool(self, name, **arguments):
        shown = ", ".join(f"{key}={json.dumps(value)}" for key, value in arguments.items())
        print(f"\n> {name}({shown})", flush=True)
        begun = time.monotonic()
        answer = self.ask("tools/call", {"name": name, "arguments": arguments})
        return list(objects(answer)), time.monotonic() - begun

    def find_and_call(self, query, tool, arguments, field, told):
        """Search for `query`, call `tool` if it was found, and print `told` of the first object with `field`."""
        answer, took = self.tool("gateway_search", query=query)
        found = [one["tool"] for one in answer if "tool" in one]
        total = next((one["total_available"] for one in answer if "total_available" in one), 0)
        print(f"  {total} found in {took * 1000:.0f} ms, among them {tool}" if tool in found else f"  found: {found}")
        if tool not in found:
            sys.exit(f"The search did not find {tool}.")
        time.sleep(READ)
        answer, took = self.tool("gateway_execute", tool=tool, arguments=arguments)
        record = next((one for one in answer if field in one), None)
        if record is None:
            sys.exit(f"No {field} in the answer: {json.dumps(answer)[:600]}")
        print(f"  {told(record)}\n  ({took:.1f} s)", flush=True)
        time.sleep(READ)


def departure(train):
    start = next(row for row in train["timeTableRows"] if row["type"] == "DEPARTURE")
    return f"Train {train['trainType']} {train['trainNumber']} leaves {start['stationShortCode']} at {start['scheduledTime']}"


def main():
    demo = Demo()
    time.sleep(2 * READ)
    tools = demo.ask("tools/list", {})["result"]["tools"]
    print("\nThe AI's whole tool list:", ", ".join(tool["name"] for tool in tools), flush=True)
    time.sleep(READ)
    demo.find_and_call("metar", "demo:aviation_weather_api_data_metar", {"ids": "KJFK"}, "rawOb",
                       lambda report: report["rawOb"])
    trains = "demo:digitraffic_rail_api_v1_live_trains_station_by_departure_station_by_arrival_station"
    demo.find_and_call("live trains station", trains, {"departure_station": "HKI", "arrival_station": "TPE", "limit": 1},
                       "timeTableRows", departure)
    demo.program.stdin.close()
    demo.program.wait(timeout=30)
    print("\nThe demo has ended.", flush=True)


if __name__ == "__main__":
    main()
