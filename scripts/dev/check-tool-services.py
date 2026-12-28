#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Ask each web service behind a shipped tool that needs no key one question.

The address is built from the tool file, so the file and the service are
checked together. One call per tool, one second apart. Results:

  ok       the service answered and the answer holds the listed fields
  changed  it answered, but in another shape, or not as JSON
  dead     its name does not exist, or it refused the address (4xx)
  unclear  busy (429, 5xx) or no answer in time: worth a look if it stays

Exit 1 when a tool is changed or dead. `--self-check` needs no network.
"""

import json
import os
import pathlib
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2] / "capabilities"
AGENT = "mcp-gateway/4.0 (+https://github.com/MikkoParkkola/mcp-gateway)"
REPO = {"owner": "MikkoParkkola", "repo": "mcp-gateway"}
HELSINKI = {"latitude": 60.17, "longitude": 24.94}

# Tool file, inputs, and fields the answer must hold (dotted, 0 = first item).
# For a tool that answers in text: words the text must hold.
SERVICES = [
    ("entertainment/musicbrainz_search", {"query": "radiohead", "type": "artist", "limit": 1}, ["count", "artists.0.name"]),
    ("entertainment/random_joke", {"category": "Any"}, ["type"]),
    ("entertainment/trivia_question", {"amount": 1}, ["response_code", "results.0.question"]),
    ("finance/ecb_exchange_rates", {"currency": "USD", "date": "2024-01-15"}, ["OBS_VALUE", "2024-01-15"]),
    ("finance/prh_company", {"business_id": "0112038-9"}, ["totalResults", "companies.0.businessId.value"]),
    ("finance/yahoo_stock_quote", {"symbol": "AAPL"}, ["symbol", "regularMarketPrice", "regularMarketVolume"]),
    ("food/openfoodfacts_product", {"barcode": "3017620422003"}, ["product.product_name", "product.nutriments"]),
    ("knowledge/github_get_release", REPO, ["tag_name"]),
    ("knowledge/github_get_repo", REPO, ["full_name"]),
    ("knowledge/github_search_repos", {"q": "mcp-gateway", "per_page": 1}, ["total_count", "items.0.full_name"]),
    ("knowledge/hackernews_ask", {}, ["0"]),
    ("knowledge/hackernews_get_item", {"id": 8863}, ["id", "type", "by", "time"]),
    ("knowledge/hackernews_show", {}, ["0"]),
    ("knowledge/hackernews_top", {}, ["0"]),
    ("knowledge/hackernews_user", {"username": "pg"}, ["id", "created", "karma"]),
    ("knowledge/internet_archive_changes", {"query": "nasa", "since": "2024-01-01", "rows": 1}, ["response.docs"]),
    ("knowledge/internet_archive_metadata", {"identifier": "nasa"}, ["metadata.identifier"]),
    ("knowledge/internet_archive_search", {"query": "nasa", "rows": 1}, ["response.docs.0"]),
    ("knowledge/public_holidays", {"year": 2026, "country_code": "FI"}, ["0.date", "0.name"]),
    ("knowledge/semantic_scholar", {"query": "attention", "limit": 1}, ["total", "data.0.paperId"]),
    ("knowledge/wayback_availability", {"url": "archive.org"}, ["archived_snapshots"]),
    ("knowledge/wayback_cdx", {"url": "archive.org", "limit": 1}, ["0.0"]),
    ("knowledge/weather", HELSINKI, ["current.temperature_2m", "daily.time.0"]),
    ("knowledge/weather_current", HELSINKI, ["current.temperature_2m"]),
    ("maps/geocode", {"name": "Helsinki"}, ["results.0.latitude"]),
    ("maps/nominatim_reverse", HELSINKI, ["display_name"]),
    ("maps/nominatim_search", {"q": "Helsinki", "limit": 1}, ["0.display_name"]),
    ("maps/osrm_route", {"from_latitude": 60.17, "from_longitude": 24.94, "to_latitude": 60.2, "to_longitude": 24.96}, ["code", "routes.0.distance"]),
    ("maps/overpass_nearby", {**HELSINKI, "category": "cafe", "radius": 500, "limit": 1}, ["elements.0.id"]),
    ("maps/photon_search", {"q": "Helsinki", "limit": 1}, ["features.0.geometry"]),
    ("utility/random_user", {"results": 1}, ["results.0.name"]),
    ("utility/uuid_generate", {"count": 1}, ["0"]),
]


def request_for(tool, inputs):
    """The address and headers the gateway would use, and the provider config."""
    definition = yaml.safe_load((ROOT / f"{tool}.yaml").read_text())
    config = definition["providers"]["primary"]["config"]
    values = {**config.get("static_params", {}), **inputs}

    def fill(template):
        return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m[1], m[0])), str(template))

    url = fill(config.get("endpoint") or config["base_url"] + config.get("path", ""))
    if "{" in url:
        raise ValueError(f"{tool}: give a value for each name in {url}")
    query = {k: fill(v) for k, v in config.get("params", {}).items()}
    query = {k: v for k, v in query.items() if v and not re.search(r"\{\w+\}", v)}
    query |= {name: values[k] for k, name in config.get("param_map", {}).items() if k in values}
    sent = {*config.get("params", {}), *config.get("param_map", {})}
    query |= {k: v for k, v in config.get("static_params", {}).items() if k not in sent}
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url, {**config.get("headers", {}), "User-Agent": AGENT}, config


def at(value, path):
    """The value at a dotted path; KeyError, IndexError or TypeError if absent."""
    for step in re.findall(r"\w+", path):
        value = value[int(step)] if isinstance(value, list) else value[step]
    return value


def verdict(status, body, fields, config):
    if status == 429 or status >= 500:
        return "unclear", f"HTTP {status}"
    if status >= 400:
        return "dead", f"HTTP {status}"
    if config.get("response_format") == "text":
        missing = [word for word in fields if word not in body]
    else:
        try:
            answer = at(json.loads(body), config.get("response_path") or "")
        except (ValueError, LookupError, TypeError):
            return "changed", "not JSON, or without " + config.get("response_path", "a body")
        missing = []
        for field in fields:
            try:
                at(answer, field)
            except (LookupError, TypeError, ValueError):
                missing.append(field)
    return ("changed", "missing: " + ", ".join(missing)) if missing else ("ok", "")


def ask(url, headers, fields, config):
    try:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=55) as response:
            return verdict(response.status, response.read().decode("utf-8", "replace"), fields, config)
    except urllib.error.HTTPError as error:
        return verdict(error.code, "", fields, config)
    except OSError as error:
        return no_answer(error)


def no_answer(error):
    reason = getattr(error, "reason", error)
    # EAI_AGAIN: the name server did not answer, which says nothing of the name.
    gone = isinstance(reason, socket.gaierror) and reason.errno != socket.EAI_AGAIN
    return "dead" if gone else "unclear", str(reason)


def self_check():
    """Every result can happen, and every listed tool gives a full address."""
    for tool, inputs, _ in SERVICES:
        request_for(tool, inputs)
    listed = {"response_path": "a[0].b"}
    cases = [
        (verdict(200, '{"a": [{"b": {"c": 1}}]}', ["c"], listed), "ok"),
        (verdict(200, '{"a": [{"b": {"c": 1}}]}', ["d"], listed), "changed"),
        (verdict(200, "<html>", ["c"], {}), "changed"),
        (verdict(200, "one,two", ["two"], {"response_format": "text"}), "ok"),
        (verdict(200, "one,two", ["six"], {"response_format": "text"}), "changed"),
        (verdict(404, "", [], {}), "dead"),
        (verdict(503, "", [], {}), "unclear"),
        (no_answer(urllib.error.URLError(socket.gaierror(socket.EAI_NONAME, "no such name"))), "dead"),
        (no_answer(urllib.error.URLError(socket.gaierror(socket.EAI_AGAIN, "try again"))), "unclear"),
        (no_answer(TimeoutError("too slow")), "unclear"),
    ]
    for number, ((result, why), expected) in enumerate(cases):
        if result != expected:
            sys.exit(f"self-check {number}: expected {expected}, got {result} ({why})")
    print(f"self-check: {len(cases)} cases and {len(SERVICES)} addresses")


def main():
    if sys.argv[1:] == ["--self-check"]:
        return self_check()
    rows = []
    for tool, inputs, fields in SERVICES:
        url, headers, config = request_for(tool, inputs)
        result, why = ask(url, headers, fields, config)
        rows.append((tool, result, why))
        print(f"{result:8} {tool} {why}", flush=True)
        time.sleep(1)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            out.write("| tool | result | why |\n|---|---|---|\n")
            out.writelines(f"| {tool} | {result} | {why} |\n" for tool, result, why in rows)
    return 1 if any(result in ("changed", "dead") for _, result, _ in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
