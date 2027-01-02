"""The demo's live trial: 17 calls, one for each service, 5 record calls, then 8 to GitHub; each once, in this order.
It calls nothing when GitHub takes fewer than nine. Args: <program> <folder for the answers>. Never merged or published."""
import csv
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

PAUSE_SECONDS = 5  # longer than any service's limit but GitHub's: no call is refused for the one before it
GITHUB_PAUSE_SECONDS = 61
ONE = {"limit": 1}


def first(answer):
    """The first record of a list of records, or nothing."""
    return next((o["features"][0] for o in objects(answer) if o.get("features")), {})


def in_box(answer):
    point = (first(answer).get("geometry") or {}).get("coordinates", [0, 0])
    return -75.9 <= point[0] <= -75.5 and 45.2 <= point[1] <= 45.6


def says(word):
    return lambda answer: word in text(answer)


def has(name, value):
    return lambda answer: any(str(o.get(name)).lower() == value.lower() for o in objects(answer))


def one_entry(answer):
    return any(isinstance(o.get("data"), list) and len(o["data"]) == 1 for o in objects(answer))


def one_record(answer):
    return bool(first(answer).get("id"))


CALLS = [
    ("aviation-weather", "aviation_weather_api_data_metar", {"ids": "KJFK"}, says("KJFK")),
    ("ca-geomet", "ca_geomet_collections_climate_stations_items", {"bbox": [-75.9, 45.2, -75.5, 45.6], **ONE}, in_box),
    ("crates-io", "crates_io_api_v1_crates_by_name", {"name": "serde"}, says("serialization/deserialization")),
    ("datacite", "datacite_clients", {"page[size]": 1}, one_entry),
    ("digitraffic-marine", "digitraffic_marine_api_port_call_v2_ports_by_locode", {"locode": "FIHEL"}, says("Helsin")),
    ("digitraffic-rail", "digitraffic_rail_api_v1_metadata_stations", {}, says("stationShortCode")),
    ("digitraffic-road", "digitraffic_road_api_tms_v1_stations", {}, says("features")),
    ("ebi-ols4", "ebi_ols4_api_ontologies_by_onto", {"onto": "go"}, says("Gene Ontology")),
    ("ebi-proteins", "ebi_proteins_coordinates_location_by_accession_by_pstart_by_pend",
     {"accession": "P05067", "pStart": 10, "pEnd": 20}, says("P05067")),
    ("github", "github_repos_by_owner_by_repo", {"owner": "rust-lang", "repo": "rust"}, has("full_name", "rust-lang/rust")),
    ("nws", "nws_points_by_latitude_by_longitude", {"latitude": 39.7456, "longitude": -97.0892}, says("forecastOffice")),
    ("pdok-bgt", "pdok_bgt_collections_bak_items", ONE, one_record),
    ("pdok-brk", "pdok_brk_collections_bebouwing_items", ONE, one_record),
    ("pdok-cbs", "pdok_cbs_collections_arbeidsmarktregio_labelpoint_items", ONE, one_record),
    ("pokeapi", "pokeapi_api_v2_pokemon_by_id", {"id": "25"}, says("pikachu")),
    ("usgs-samples", "usgs_samples_samples_data_summary_by_monitoringlocationidentifier",
     {"monitoringLocationIdentifier": "USGS-04183500"}, says("USGS-04183500")),
    ("usgs-water", "usgs_water_collections_daily_items", ONE, one_record),
]
RECORDS = [2, 12, 13, 14, 17]  # the calls whose record is then asked for by its id
REPO = "github_repos_by_owner_by_repo_"
CLI = {"owner": "cli", "repo": "cli"}
BOOK = {"owner": "rust-lang", "repo": "mdBook"}
# One call for each kind of GitHub tool that may need an account. Each of these has such data, seen with an account,
# but for the last: GitHub's public roadmap is a project of that organization.
KINDS = [
    (f"{REPO}pages", BOOK, says('"html_url"')),
    (f"{REPO}code_scanning_codeql_databases", CLI, has("language", "go")),
    (f"{REPO}actions_caches", {**CLI, "per_page": 1}, says('"size_in_bytes"')),
    (f"{REPO}actions_oidc_customization_sub", CLI, says('"include_claim_keys"')),
    (f"{REPO}issue_types", CLI, has("name", "Feature")),
    (f"{REPO}pages_deployments_by_pages_deployment_id",
     {**BOOK, "pages_deployment_id": "e5cfc56dd8c3a3845469f89f169dc368c7b25942"}, has("status", "succeed")),
    (f"{REPO}attestations_by_subject_digest", {**CLI, "per_page": 1, "subject_digest":
     "sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"}, says('"bundle"')),
    ("github_orgs_by_org_projectsv2", {"org": "github", "per_page": 1}, says('"title"')),
]


def unpacked(value):
    """`value` with every text that holds JSON read as JSON: the gateway puts a tool's answer into a text."""
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            return unpacked(json.loads(value))
        except ValueError:
            return value
    if isinstance(value, dict):
        return {key: unpacked(one) for key, one in value.items()}
    return [unpacked(one) for one in value] if isinstance(value, list) else value


def objects(value):
    if isinstance(value, dict):
        yield value
    for one in value.values() if isinstance(value, dict) else value if isinstance(value, list) else []:
        yield from objects(one)


def text(value):
    return json.dumps(value, ensure_ascii=False)


class Demo:
    def __init__(self, program):
        self.last, self.started = 0, time.monotonic()
        self.program = subprocess.Popen([program, "demo"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(self, message):
        self.program.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.program.stdin.flush()

    def ask(self, method, params):
        """The answer, and how many seconds it took."""
        self.last += 1
        begun = time.monotonic()
        self.send({"id": self.last, "method": method, "params": params})
        for line in self.program.stdout:
            answer = json.loads(line)
            if answer.get("id") == self.last:
                return answer, time.monotonic() - begun
        sys.exit("the demo ended without an answer")

    def tool(self, name, arguments):
        return self.ask("tools/call", {"name": name, "arguments": arguments})

    def peak_mb(self):
        lines = Path(f"/proc/{self.program.pid}/status").read_text().splitlines()
        return next(int(line.split()[1]) for line in lines if line.startswith("VmHWM")) / 1024


def github_left():
    """How many calls without an account GitHub still takes from this address, and when that starts anew. It sends no
    sign-in, and GitHub does not count this question."""
    ask = urllib.request.Request("https://api.github.com/rate_limit", headers={"User-Agent": "mcp-gateway"})
    with urllib.request.urlopen(ask, timeout=30) as answer:
        core = json.load(answer)["resources"]["core"]
    return core["remaining"], time.strftime("%H:%M:%S UTC", time.gmtime(core["reset"]))


def main(program, folder):
    left, anew = github_left()
    print(f"GITHUB takes {left} more calls from this address; it starts anew at {anew}")
    if left < 9:
        sys.exit("NOTHING CALLED: nine are needed")
    folder = Path(folder)
    folder.mkdir(parents=True)
    with open("scripts/release/demo_pack/services.tsv", encoding="utf-8") as lines:
        credits = {row["service"]: row["credit"] for row in csv.DictReader(lines, delimiter="\t")}
    demo, searches, ids, failed = Demo(program), [], {}, 0
    demo.ask("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "trial", "version": "0"}})
    demo.send({"method": "notifications/initialized"})
    demo.ask("tools/list", {})
    print(f"READY {time.monotonic() - demo.started:.3f} s from the start to the list of tools (goal 3)")
    found, _ = demo.tool("gateway_search", {"query": "*", "limit": 1})
    print("COUNT", next(o["total_available"] for o in objects(unpacked(found)) if "total_available" in o), "tools")
    print(f"MEMORY {demo.peak_mb():.1f} MB after the start")
    for _, tool, *_ in CALLS * 2:
        demo.tool("gateway_search", {"query": tool})
    print(f"MEMORY {demo.peak_mb():.1f} MB after {2 * len(CALLS)} searches, before the first call")

    def call(number, service, tool, inputs, good, pause=None):
        nonlocal failed
        time.sleep(pause or PAUSE_SECONDS)
        shown, seconds = demo.tool("gateway_search", {"query": tool})
        searches.append(seconds)
        raw, took = demo.tool("gateway_execute", {"tool": f"demo:{tool}", "arguments": inputs})
        (folder / f"{number}-{service}.json").write_text(json.dumps(raw, ensure_ascii=False, indent=1))
        answer = unpacked(raw)
        refused = "error" in raw or any(o.get("isError") is True for o in objects(answer))
        whole = text(answer)
        try:
            right = bool(good(answer))
        except (AttributeError, IndexError, KeyError, TypeError) as error:  # an unknown form must not stop the rest
            right = print(f"  CHECK {error!r}")
        # A long answer is cut, so its JSON cannot be read; words in it still can.
        checks = {"found": tool in text(unpacked(shown)), "answered": not refused,
                  "credit": not credits[service] or credits[service] in whole, "content": bool(right)}
        wrong = [name for name, holds in checks.items() if not holds]
        failed += bool(wrong)
        print(f"CALL {number} {service} {tool}: {'passed' if not wrong else 'NOT passed: ' + ', '.join(wrong)}"
              f" | search {seconds * 1000:.0f} ms, call {took:.2f} s, {len(whole)} characters"
              f"{', cut' if 'Answer cut' in whole else ''} | MEMORY {demo.peak_mb():.1f} MB")
        if wrong:
            print("  TEXT", whole[:1500])
        return answer

    for number, one in enumerate(CALLS, 1):
        answer = call(number, *one)
        ids[number] = first(answer).get("id") if number in RECORDS else None
    for number in RECORDS:
        service, tool, _, _ = CALLS[number - 1]
        if not (record := ids.get(number)):
            failed += 1
            print(f"CALL {number}b {service}: NOT sent, call {number} gave no id")
            continue
        print(f"  the id from call {number}: {record}")
        call(f"{number}b", service, f"{tool}_by_featureid", {"featureId": str(record)}, has("id", str(record)))
    for number, one in enumerate(KINDS, 23):
        call(number, "github", *one, GITHUB_PAUSE_SECONDS)
    searches.sort()
    print(f"SEARCH {len(searches)} times: middle {searches[len(searches) // 2] * 1000:.0f} ms, "
          f"longest {searches[-1] * 1000:.0f} ms (goal 100)")
    print(f"MEMORY {demo.peak_mb():.1f} MB at most (goal 200)")
    demo.program.stdin.close()
    print("END of the demo, exit", demo.program.wait(timeout=30), "|", failed, "not passed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    os.environ["PYTHONUNBUFFERED"] = "1"
    main(sys.argv[1], sys.argv[2])
