# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Make the demo's pack (src/demo/pack.json) from finished tool files and the two reviewed lists in demo_pack/.

A tool file gives a tool's description, schemas, address and query. Its pace, credit, headers, timeout and read-only
mark come from the lists, whatever the file says.

  build_demo_pack.py FOLDER       make the pack from the tool files (*.yaml) in FOLDER and the folders in it
  build_demo_pack.py --hashes LOG fill in the hashes a test run printed for new or changed tools
  build_demo_pack.py --join SERVICE DESCRIPTION NEW
                                  before the tool files are made: write NEW, the description with the listed address
                                  as its only server, our definitions (OUTSIDE) and without the inputs in LEFT_OUT"""

import collections
import csv
import fnmatch
import gzip
import json
import pathlib
import re
import sys

import yaml

LISTS = pathlib.Path(__file__).with_name("demo_pack")
PACK = pathlib.Path(__file__).parents[2] / "src/demo/pack.json"
# Two limits: the program grows by the pack as it is, and so does a direct download; a packed install by the packed
# size.
MAX_BYTES = 4 * 1024 * 1024
MAX_PACKED_BYTES = 256 * 1024
LONG_TEXT = 2000
TIMEOUT_SECONDS = 15
# The fields a tool file may hold. The program holds the finished file to its own list (src/demo/check.rs).
FIELDS = {
    "": {"fulcrum", "name", "description", "attribution", "schema", "metadata", "cache", "providers", "auth"},
    "schema": {"input", "output"},
    "providers": {"primary"},
    "providers/primary": {"service", "timeout", "rate_limit", "config", "cost_per_call"},
    "providers/primary/config": {"base_url", "path", "method", "headers", "params", "styles", "static_params"},
}
# What the importer writes for a tool without a sign-in. Any other stops the build, but for the services listed here,
# each with the reason why its tools work without one.
NO_AUTH = {"required": False, "type": "none"}
AUTH_DROPPED = {
    "nws": "it takes a User-Agent header as its key, and the list of services has one; its other key is a trial",
}
# The inputs that pick the form of an answer, the forms that the demo reads, best first, and some that it does not.
FORM_INPUTS = {"f", "format", "mimetype"}
JSON_FORMS = ("json", "application/json", "geojson")
OTHER_FORMS = {"csv", "decoded", "html", "iwxxm", "jsonld", "kml", "md", "raw", "text", "text/csv", "text/html", "tsv", "xml"}
# Optional inputs that the importer cannot send, so that it would leave out the whole tool: path, input, reason.
LEFT_OUT = {
    "ca-geomet": [("/collections/*/items", "vendorSpecificParameters", "any extra input, with no names given")],
    "nws": [
        ("/gridpoints/{wfo}/{x},{y}/forecast", "Feature-Flags", "a list in a header; it turns on trial formats"),
        ("/gridpoints/{wfo}/{x},{y}/forecast/hourly", "Feature-Flags", "the same"),
    ],
}


class LOADER(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Reads plain words as the program does: a date, `no` and `on` are texts."""

    yaml_implicit_resolvers = {}


for kind, form, first in [
    ("bool", "true|True|TRUE|false|False|FALSE", "tTfF"), ("null", "~|null|Null|NULL|", ["~", "n", "N", ""]),
    ("int", "[-+]?(0|[1-9][0-9]*)", "-+0123456789"),
    ("float", r"[-+]?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?", "-+0123456789"),
]:
    LOADER.add_implicit_resolver(f"tag:yaml.org,2002:{kind}", re.compile(f"(?:{form})$"), first)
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


def known(file, tool, service):
    """Refuse a listed tool that holds anything the pack has no place for."""
    for place, fields in FIELDS.items():
        here = tool
        for name in filter(None, place.split("/")):
            here = here.get(name) or {}
        if unknown := sorted(set(here) - fields):
            raise Refused(f"{file}: the field {place}/{unknown[0]} is not known")
    if tool.get("auth", NO_AUTH) != NO_AUTH and service not in AUTH_DROPPED:
        raise Refused(f"{file}: it has a sign-in, and {service} is not on the list of those without one")
    primary = tool["providers"]["primary"]
    if primary["service"] != "rest":
        raise Refused(f"{file}: its service is not rest")
    config = primary["config"]
    inputs = tool["schema"]["input"].get("properties", {})
    for name, value in config.get("params", {}).items():
        if "{" in str(value) and str(value)[1:-1] not in inputs:
            raise Refused(f"{file}: {name} is filled with something other than one input")
    for name, style in config.get("styles", {}).items():
        if style != "commas":
            raise Refused(f"{file}: the style {style} of {name} is not commas")
    for name, value in config.get("static_params", {}).items():
        if f"{{{name}}}" not in config["path"] or not re.fullmatch(r"[A-Za-z0-9_-]+", str(value)):
            raise Refused(f"{file}: the fixed value of {name} is not a plain part of the path")


def pairs(text):
    """The names and values of a list's field: name=value;name=value"""
    return dict(part.split("=", 1) for part in text.split(";") if part)


def inputs_kept(tool, name, named):
    """The tool's input schema without the optional inputs for the headers in `named`, and those headers. A part of
    the path with one possible value is an input with that value, so that the path stays the listed one."""
    schema = dict(tool["schema"]["input"])
    schema["properties"] = dict(schema.get("properties", {}))
    for part, value in tool["providers"]["primary"]["config"].get("static_params", {}).items():
        schema["properties"][part] = {"type": "string", "enum": [str(value)]}
        schema["required"] = [*schema.get("required", []), part]
    dropped = set()
    for header, value in tool["providers"]["primary"]["config"].get("headers", {}).items():
        if header.lower() in named and schema["properties"].pop(str(value)[1:-1], None) is not None:
            dropped.add(header.lower())
            if str(value)[1:-1] in schema.get("required", []):
                raise Refused(f"{name}: the input {str(value)[1:-1]} is required")
    return schema, dropped


def is_object(output):
    """Whether the gateway takes an answer with this schema for an object."""
    return output["type"] == "object" if "type" in output else "properties" in output


def loadable(file):
    """Refuse a finished tool that would stop the demo's start: one bad tool is enough for that."""
    name, output = file["name"], file["schema"]["output"]
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise Refused(f"{name}: a name has small letters, digits and _ only")
    pace = file["providers"]["primary"]["rate_limit"]["interval_ms"]
    if not 1 <= pace <= 600_000:
        raise Refused(f"{name}: its pace of {pace} ms is not from 1 to 600000")
    place = output.get("properties", {}).get("attribution", {}).get("type")
    if "attribution" in file and not (file["attribution"].strip() and is_object(output) and place == "string"):
        raise Refused(f"{name}: its answer has no place for the credit")


def only_json(params, inputs, name):
    """The query with the JSON form as a fixed value. The input for the form goes out of `inputs`: the demo reads JSON,
    so another form would only fail."""
    for key, value in params.items():
        schema = inputs["properties"].get(value[1:-1], {}) if "{" in value else {}
        forms = [str(form) for form in schema.get("enum") or schema.get("items", {}).get("enum") or []]
        if "{" in value and key.lower() in FORM_INPUTS:
            # Without a list the name alone is no proof: then only the input's own default counts.
            fixed = next((form for form in JSON_FORMS if form in (forms or [schema.get("default")])), None)
            if not fixed:
                raise Refused(f"{name}: {key} offers no JSON")
            params[key] = fixed
            inputs["properties"].pop(value[1:-1])
            if "required" in inputs:
                inputs["required"] = [one for one in inputs["required"] if one != value[1:-1]]
        elif other := sorted(form for form in forms if form.lower() in OTHER_FORMS):
            raise Refused(f"{name}: {key} offers an answer that is not JSON: {other[0]}")
    return params


def finished(tool, inputs, name, address, service):
    """The tool as the pack holds it, and its reviewed entry without a hash."""
    origin = "/".join(address.split("/")[:3])
    path = address[len(origin):]
    old = tool["providers"]["primary"]["config"]
    headers, reviewed = pairs(service["headers"]), pairs(service["fixed_query"])
    params = only_json({key: str(value) for key, value in old.get("params", {}).items()}, inputs, name)
    for key, value in params.items():
        # The value stays out of the message: it may be a credential.
        if "{" not in value and reviewed.get(key) != value and not (key.lower() in FORM_INPUTS and value in JSON_FORMS):
            raise Refused(f"{name}: the fixed value of {key} is not on the list of services")
    # A file's own headers are gone here, so an input meant for one would never be sent.
    sent = set(re.findall(r"\{([^}]+)\}", " ".join([path, *params.values()])))
    if unsent := sorted(set(inputs["properties"]) - sent):
        raise Refused(f"{name}: the input {', '.join(unsent)} is never sent")
    if unfilled := sorted(sent - set(inputs["properties"])):
        raise Refused(f"{name}: nothing fills {', '.join(unfilled)}")
    config = {"base_url": origin, "path": path, "method": old["method"], "headers": headers, "params": params,
              "styles": old.get("styles")}
    output = dict(tool["schema"].get("output") or {"type": "object"})
    file = {"fulcrum": "1.0", "name": name, "description": tool["description"]}
    if service["credit"]:
        if not is_object(output):
            # The gateway sends such an answer as `results`, beside the credit, and checks it after that.
            output = {"type": "object", "properties": {"results": output}}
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
    loadable(file)
    return yaml.safe_dump(file, sort_keys=False, allow_unicode=True, width=1000), entry


def build(files, operations, services, old):
    """The pack, and what was left out how many times: files not on the list, and inputs for a named header."""
    tools, left_out, idle = {}, collections.Counter(), {}
    for _, method, _, name in operations:
        if method not in ("GET", "HEAD"):
            raise Refused(f"{name}: its method {method} is not GET or HEAD")
    hosts = {"/".join(row["base"].split("/")[:3]) for row in services.values()}
    for file in sorted(files.rglob("*.yaml")):
        tool = yaml.load(file.read_text(encoding="utf-8"), LOADER)
        config = tool["providers"]["primary"]["config"]
        address = config["base_url"] + config["path"]
        if "/".join(address.split("/")[:3]) not in hosts:
            raise Refused(f"{file.name}: {config['base_url']} is not the address of a listed service")
        tools.setdefault((config["method"], address), []).append((file.name, tool))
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
        file, tool = found[0]
        known(file, tool, service)
        named = set(filter(None, row["headers_left_out"].lower().split(";")))
        inputs, dropped = inputs_kept(tool, name, named)
        idle[service] = idle.get(service, named) - dropped
        left_out.update(f"input for the header {header}" for header in dropped)
        text, entry = finished(tool, inputs, name, address[1], row)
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
    return json.dumps(yaml.load(text, LOADER), sort_keys=True)


def packed(content):
    """How many bytes `content` has when packed, the same each time."""
    return len(gzip.compress(content, 9, mtime=0))


def written(pack):
    """The pack as text, within its limits."""
    text = json.dumps(pack, indent=1, ensure_ascii=False) + "\n"
    if (size := len(text.encode())) > MAX_BYTES:
        raise Refused(f"the pack has {size} bytes, more than {MAX_BYTES}")
    if (size := packed(text.encode())) > MAX_PACKED_BYTES:
        raise Refused(f"the pack has {size} bytes when packed, more than {MAX_PACKED_BYTES}")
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


def definition(document, one):
    """The input `one` of `document`: ours for one from another file, else what its reference names."""
    address, _, part = one.get("$ref", "").partition("#")
    if address:
        if not (ours := OUTSIDE.get(f"{address.rsplit('/', 1)[-1]}#{part}")):
            raise Refused(f"{one['$ref']}: there is no definition for this input")
        return ours
    for name in filter(None, part.split("/")):
        document = document[name]
    return document if part else one


def joined(document, base, listed, left_out=()):
    """`document` with `base` as its only server, our definitions written in and the inputs in `left_out` gone, and
    what was done how many times. The `listed` paths say what stands before the document's own ones."""
    paths, done = document["paths"], collections.Counter()
    starts = {listed[0].removesuffix(path) for path in paths if listed[0].endswith(path)}
    starts = [start for start in starts if all(
        path.startswith(start) and path[len(start):] in paths for path in listed)]
    if len(starts) != 1:
        raise Refused(f"{base}: the listed paths are not the document's paths after one common start")
    document["servers"] = [{"url": "/".join(base.split("/")[:3]) + starts[0]}]
    for path, item in paths.items():
        for place in [item, *(part for part in item.values() if isinstance(part, dict))]:
            place.pop("servers", None)
            kept = []
            for one in place.get("parameters", []):
                found = definition(document, one)
                rows = [row for row in left_out if fnmatch.fnmatchcase(path, row[0]) and found["name"] == row[1]]
                if rows and found.get("required"):
                    raise Refused(f"{path}: the input {found['name']} is required")
                if rows:
                    done[f"{rows[0][1]} left out of {rows[0][0]}"] += 1
                    continue
                if found in OUTSIDE.values():
                    done["inputs written in"] += 1
                    one = found
                kept.append(one)
            if "parameters" in place:
                place["parameters"] = kept
    for pattern, name, _ in left_out:
        if not done[f"{name} left out of {pattern}"]:
            raise Refused(f"{pattern}: no input {name} to leave out")
    return document, done


def main(arguments):
    if arguments[:1] == ["--join"] and len(arguments) == 4:
        _, service, description, new = arguments
        listed = [path for of, _, path, _ in operations() if of == service]
        if not listed:
            raise Refused(f"{service}: it has no listed tools")
        document = yaml.load(pathlib.Path(description).read_text(encoding="utf-8"), LOADER)
        document, done = joined(document, services()[service]["base"], listed, LEFT_OUT.get(service, ()))
        pathlib.Path(new).write_text(json.dumps(document, ensure_ascii=False, default=str), encoding="utf-8")
        for what, times in done.items():
            print(f"{service}: {what}, {times}")
        return
    old = json.loads(PACK.read_text(encoding="utf-8"))
    if arguments[:1] == ["--hashes"] and len(arguments) == 2:
        pack = with_hashes(old, pathlib.Path(arguments[1]).read_text(encoding="utf-8"))
    elif len(arguments) == 1:
        pack, left_out = build(pathlib.Path(arguments[0]), operations(), services(), old)
        content = written(pack).encode()
        print(f"{len(pack['entries'])} tools, {len(content)} bytes, {packed(content)} when packed")
        for what, times in left_out.items():
            print(f"left out: {what}, {times}")
        for name, text in pack["files"].items():
            if len(yaml.load(text, LOADER)["description"]) > LONG_TEXT:
                print(f"warning: {name} has a text over {LONG_TEXT} characters")
    else:
        sys.exit(__doc__)
    PACK.write_text(written(pack), encoding="utf-8")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as refusal:
        sys.exit(f"no pack is made: {refusal}")
