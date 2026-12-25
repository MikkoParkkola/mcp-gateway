# The gateway race

One command races MCP gateways on this machine:

```bash
cargo build --release            # builds mcp-gateway and the race's own tools
python3 benchmarks/race/race.py --binary target/release/mcp-gateway --out race.json
```

It needs Linux, Docker, Python 3.11 or newer and nothing else running. Add `--against none` to measure only
mcp-gateway, or give `--binary old=PATH --binary new=PATH` to compare two builds. `--help` lists the rest.

## What happens

1. The race's tool server starts on port 29001. It is the only backend of every gateway.
2. Each gateway starts alone in a container on the host network, with the settings in `contenders.py`, and must give
   a right answer before it is timed.
3. Before each measurement, the same load goes **straight to the tool**. That is what the machine could do at that
   moment, and what the added time is measured from.
4. The container is removed. The next round starts with a different gateway.

Every answer is checked: status 200, the value this call sent inside it, and a tool error only where one was meant.
Anything else counts as wrong, and a wrong answer is never counted as a call.

## How to read the table

| Column | Meaning |
|---|---|
| Added, median and 1 in 100 | The gateway's time minus the straight-to-tool time of the same round. |
| Calls a second | Flat out, at that number of connections. The load generator and tool share the machine. |
| Share of straight | Calls a second as a share of the control's. Compare this on a busy machine. |
| Processor a call | User and system time of the gateway's processes, divided by the calls. It moves far less with other load than time does. Four cores give at most 4,000,000 divided by this, in calls a second. |
| Memory | Resident memory after the load, shared pages counted once. |

The line under the table shows how far the control itself moved. A difference between two gateways that is smaller
than that is noise.

## Traffic

`--tool echo` (the default) sends calls that never repeat to a tool with no annotations. `--tool lookup` is the same
tool declared read-only, so a gateway may cache its answers. `--scenario FILE` sends a mix; `scenarios/mixed.json` has
short, long, slow, failing and repeated calls. `--rate N` holds N calls a second and counts waiting as delay.

Echo traffic finds slow spots. It does not show what a gateway does on real work, so a claim needs recorded traffic:
write it as a scenario file.

## Settings and fairness

`contenders.py` holds the rules and every setting that is not a default. No gateway's checks are switched off,
mcp-gateway's included. If you make one of these gateways and its settings are wrong, correct them there.

Results that name other gateways are not kept in this repository until the owner approves them.
mcp-gateway's own results are in `benchmarks/results/`.
