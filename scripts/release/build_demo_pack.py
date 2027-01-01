# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Make the demo's pack (src/demo/pack.json) from finished tool files and the two reviewed lists in demo_pack/.

A tool file gives a tool's description, schemas, address and query. Its pace, credit, headers, timeout and read-only
mark come from the lists, whatever the file says.

  build_demo_pack.py FOLDER       make the pack from the tool files in FOLDER
  build_demo_pack.py --hashes LOG fill in the hashes a test run printed for new or changed tools
  build_demo_pack.py --join DESCRIPTION NEW
                                  before the tool files are made: write NEW, the JSON description with our own
                                  definition (OUTSIDE) for each input that it takes from another file"""

import collections
import csv
import json
import pathlib
import re
import sys

import yaml

LISTS = pathlib.Path(__file__).with_name("demo_pack")
PACK = pathlib.Path(__file__).parents[2] / "src/demo/pack.json"
MAX_BYTES = 2 * 1024 * 1024
LONG_TEXT = 2000
TIMEOUT_SECONDS = 15
# The fields a tool file may hold. The program holds the finished file to its own list (src/demo/check.rs).
FIELDS = {
    "": {"fulcrum", "name", "description", "attribution", "schema", "metadata", "cache", "providers"},
    "schema": {"input", "output"},
    "providers": {"primary"},
    "providers/primary": {"service", "timeout", "rate_limit", "config"},
    "providers/primary/config": {"base_url", "path", "method", "headers", "params"},
}
# The importer reads one document and leaves out a tool with an input from another file. These are our own short
# definitions of the inputs that ca-geomet and usgs-water take from other files. A list is sent as one value: a,b
OUTSIDE = {
    "ogcapi-features-1.yaml#/components/parameters/datetime":
        {"name": "datetime", "in": "query", "description": "A time or a time range.", "schema": {"type": "string"}},
    "ogcapi-features-1.yaml#/components/parameters/featureId":
        {"name": "featureId", "in": "path", "description": "The id of one record.", "required": True,
         "schema": {"type": "string"}},
    "ogcapi-features-1.yaml#/components/parameters/limit":
        {"name": "limit", "in": "query", "description": "How many records to return at most.",
         "schema": {"type": "integer", "default": 10}},
    "sortby.yaml#":
        {"name": "sortby", "in": "query", "description": "The fields to sort the records by.", "explode": False,
         "schema": {"type": "array", "items": {"type": "string"}}},
}


class Refused(Exception):
    """Why no pack is made."""


def rows(name):
    with open(LISTS / name, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file, delimiter="\t", restval=""))


def operations():
    return [(row["service"], row["method"], row["path"], row["name"]) for row in rows("operations.tsv")]


def services():
    return {row["service"]: row for row in rows("services.tsv")}


def read(file):
    """The tool in `file`, and the address it calls."""
    tool = yaml.safe_load(file.read_text(encoding="utf-8"))
    for place, known in FIELDS.items():
        here = tool
        for name in filter(None, place.split("/")):
            here = here.get(name) or {}
        if unknown := sorted(set(here) - known):
            raise Refused(f"{file.name}: the field {place}/{unknown[0]} is not known")
    primary = tool["providers"]["primary"]
    if primary["service"] != "rest":
        raise Refused(f"{file.name}: its service is not rest")
    config = primary["config"]
    inputs = tool["schema"]["input"].get("properties", {})
    for name, value in config.get("params", {}).items():
        if "{" in str(value) and str(value)[1:-1] not in inputs:
            raise Refused(f"{file.name}: {name} is filled with something other than one input")
    return tool, (config["method"], config["base_url"].rstrip("/") + config["path"])


def pairs(text):
    """The names and values of a list's field: name=value;name=value"""
    return dict(part.split("=", 1) for part in text.split(";") if part)


def inputs_kept(tool, name, named):
    """The tool's input schema without the optional inputs for the headers in `named`, and those headers."""
    schema = dict(tool["schema"]["input"])
    schema["properties"] = dict(schema.get("properties", {}))
    dropped = set()
    for header, value in tool["providers"]["primary"]["config"].get("headers", {}).items():
        if header.lower() in named and schema["properties"].pop(str(value)[1:-1], None) is not None:
            dropped.add(header.lower())
            if str(value)[1:-1] in schema.get("required", []):
                raise Refused(f"{name}: the input {str(value)[1:-1]} is required")
    return schema, dropped


def finished(tool, inputs, name, address, service):
    """The tool as the pack holds it, and its reviewed entry without a hash."""
    origin = "/".join(address.split("/")[:3])
    path = address[len(origin):]
    old = tool["providers"]["primary"]["config"]
    headers, reviewed = pairs(service["headers"]), pairs(service["fixed_query"])
    params = {key: str(value) for key, value in old.get("params", {}).items()}
    for key, value in params.items():
        # The value stays out of the message: it may be a credential.
        if "{" not in value and reviewed.get(key) != value:
            raise Refused(f"{name}: the fixed value of {key} is not on the list of services")
    # A file's own headers are gone here, so an input meant for one would never be sent.
    sent = set(re.findall(r"\{([^}]+)\}", " ".join([path, *params.values()])))
    if unsent := sorted(set(inputs["properties"]) - sent):
        raise Refused(f"{name}: the input {', '.join(unsent)} is never sent")
    if unfilled := sorted(sent - set(inputs["properties"])):
        raise Refused(f"{name}: nothing fills {', '.join(unfilled)}")
    config = {"base_url": origin, "path": path, "method": old["method"], "headers": headers, "params": params}
    output = dict(tool["schema"].get("output") or {"type": "object"})
    file = {"fulcrum": "1.0", "name": name, "description": tool["description"]}
    if service["credit"]:
        file["attribution"] = service["credit"]
        output["properties"] = {**output.get("properties", {}), "attribution": {"type": "string"}}
        output["additionalProperties"] = True
    file["schema"] = {"input": inputs, "output": output}
    file["metadata"] = {"read_only": True}
    file["providers"] = {"primary": {
        "service": "rest", "timeout": TIMEOUT_SECONDS, "rate_limit": {"interval_ms": int(service["interval_ms"])},
        "config": {key: value for key, value in config.items() if value},
    }}
    entry = {
        "origin": origin, "method": old["method"], "path": path,
        "query": [key for key, value in params.items() if "{" in value],
        "fixed_query": [[key, value] for key, value in params.items() if "{" not in value],
        "headers": [list(header) for header in headers.items()], "definition": "", "shorten": service["shorten"],
    }
    return yaml.safe_dump(file, sort_keys=False, allow_unicode=True, width=1000), entry


def build(files, operations, services, old):
    """The pack, and what was left out how many times: files not on the list, and inputs for a named header."""
    tools, left_out, idle = {}, collections.Counter(), {}
    for _, method, _, name in operations:
        if method not in ("GET", "HEAD"):
            raise Refused(f"{name}: its method {method} is not GET or HEAD")
    for file in sorted(files.iterdir()):
        tool, address = read(file)
        tools.setdefault(address, []).append(tool)
    pack, names = {"entries": {}, "files": {}}, {}
    for service, method, path, name in sorted(operations, key=lambda row: row[3]):
        if first := names.get(name.lower()):
            raise Refused(f"{first} and {name}: one name for two tools")
        names[name.lower()] = name
        row = services.get(service)
        if missing := "row" if row is None else next((f for f in ("base", "interval_ms", "shorten") if not row[f]), ""):
            raise Refused(f"{service}: the list of services has no {missing} for it")
        base = "/".join(row["base"].split("/")[:3])
        address = (method, base + path)
        found = tools.pop(address, [])
        if len(found) != 1:
            raise Refused(f"{name}: {len(found)} files for {method} {address[1]}, not one")
        named = set(filter(None, row["headers_left_out"].lower().split(";")))
        inputs, dropped = inputs_kept(found[0], name, named)
        idle[service] = idle.get(service, named) - dropped
        left_out.update(f"input for the header {header}" for header in dropped)
        text, entry = finished(found[0], inputs, name, address[1], row)
        if old and name in old["files"] and content(old["files"][name]) == content(text):
            entry["definition"] = old["entries"][name]["definition"]
        pack["entries"][name], pack["files"][name] = entry, text
    for service, headers in idle.items():
        if headers:
            raise Refused(f"{service}: no tool has an input for the header {', '.join(sorted(headers))}")
    if tools:
        left_out["files not on the list"] = sum(map(len, tools.values()))
    return pack, left_out


def content(text):
    """What a tool file says, whatever its layout: the program hashes this, not the text."""
    return json.dumps(yaml.safe_load(text), sort_keys=True)


def written(pack):
    """The pack as text, within its limit."""
    text = json.dumps(pack, indent=1, ensure_ascii=False) + "\n"
    if (size := len(text.encode())) > MAX_BYTES:
        raise Refused(f"the pack has {size} bytes, more than {MAX_BYTES}")
    return text


def with_hashes(pack, log):
    """`pack` with the hashes in `log` for the tools that have none."""
    entries = {name: dict(entry) for name, entry in pack["entries"].items()}
    for line in re.findall(r"^HASH\b.*", log, re.MULTILINE):
        if not (found := re.fullmatch(r"HASH (\S+) ([0-9a-f]{64})", line)):
            raise Refused(f"no hash in this line of the log: {line}")
        name, value = found.groups()
        if name not in entries:
            raise Refused(f"{name}: it is not in the pack")
        entries[name]["definition"] = entries[name]["definition"] or value
    return {**pack, "entries": entries}


def joined(document):
    """`document` with our definition for each input from another file, and how many there were. The rest stays."""
    count = 0
    for item in document["paths"].values():
        for place in [item, *(part for part in item.values() if isinstance(part, dict))]:
            for at, one in enumerate(place.get("parameters", [])):
                address, _, part = one.get("$ref", "").partition("#")
                if address:
                    if not (ours := OUTSIDE.get(f"{address.rsplit('/', 1)[-1]}#{part}")):
                        raise Refused(f"{one['$ref']}: there is no definition for this input")
                    place["parameters"][at] = ours
                    count += 1
    return document, count


def main(arguments):
    if arguments[:1] == ["--join"] and len(arguments) == 3:
        document, count = joined(json.loads(pathlib.Path(arguments[1]).read_text(encoding="utf-8")))
        pathlib.Path(arguments[2]).write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        return print(f"{count} inputs written in")
    old = json.loads(PACK.read_text(encoding="utf-8"))
    if arguments[:1] == ["--hashes"] and len(arguments) == 2:
        pack = with_hashes(old, pathlib.Path(arguments[1]).read_text(encoding="utf-8"))
    elif len(arguments) == 1:
        pack, left_out = build(pathlib.Path(arguments[0]), operations(), services(), old)
        print(f"{len(pack['entries'])} tools, {len(written(pack).encode())} bytes")
        for what, times in left_out.items():
            print(f"left out: {what}, {times}")
        for name, text in pack["files"].items():
            if len(yaml.safe_load(text)["description"]) > LONG_TEXT:
                print(f"warning: {name} has a text over {LONG_TEXT} characters")
    else:
        sys.exit(__doc__)
    PACK.write_text(written(pack), encoding="utf-8")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as refusal:
        sys.exit(f"no pack is made: {refusal}")
