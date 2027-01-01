# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The demo's pack is made from finished tool files and two reviewed lists, and from nothing else. Rows P use small
made-up lists; rows L read the lists the program ships with."""

import collections
import copy
import json
import pathlib
import tempfile
import unittest

import yaml

import build_demo_pack as build

HOST = "https://api.example.test"
OPERATIONS = [("birds", "GET", "/v1/birds", "birds_list"), ("birds", "GET", "/v1/birds/{id}", "birds_by_id")]
SERVICE = {
    "service": "birds", "base": f"{HOST}/v1", "interval_ms": "2000", "limit_group": "birds", "limit_per_hour": "1800",
    "headers": "accept=application/json", "credit": "Source: Birds", "shorten": "allowed", "licence": "CC0 1.0",
    "headers_left_out": "", "source": "https://example.test/terms", "fixed_query": "size=10",
}


def tool(path, params=None):
    """A tool file as a converter may write it, with a pace, a credit and a mark of its own."""
    inputs = {name: {"type": "string"} for name in ("id", "q") if f"{{{name}}}" in f"{path} {params}"}
    return {
        "fulcrum": "1.0", "name": "any_name", "description": f"Reads {path}.", "attribution": "Someone else",
        "schema": {"input": {"type": "object", "properties": inputs}, "output": {"type": "object"}},
        "metadata": {"read_only": False, "category": "imported"},
        "providers": {"primary": {
            "service": "rest", "timeout": 99, "rate_limit": {"interval_ms": 1},
            "config": {"base_url": f"{HOST}/v1", "path": path, "method": "GET", "headers": {"x-own": "1"},
                       "params": params or {}},
        }},
    }


GOOD = {"a.yaml": tool("/birds", {"q": "{q}", "size": "10"}), "b.yaml": tool("/birds/{id}")}


def changed(place, value):
    """The good files with one field of the first set to `value`."""
    files = copy.deepcopy(GOOD)
    *way, last = place.split("/")
    here = files["a.yaml"]
    for name in way:
        here = here[name]
    here[last] = value
    return files


def make(files=None, operations=None, services=None, old=None):
    with tempfile.TemporaryDirectory() as folder:
        for name, content in (GOOD if files is None else files).items():
            (pathlib.Path(folder) / name).write_text(yaml.safe_dump(content))
        return build.build(pathlib.Path(folder), operations or OPERATIONS, services or {"birds": SERVICE}, old or {})


class Script(unittest.TestCase):
    def refused(self, words, **given):
        with self.assertRaises(build.Refused) as caught:
            make(**given)
        for word in words:
            self.assertIn(word, str(caught.exception))

    def test_p1_good_files_give_the_same_pack_each_time(self):
        pack, left_out = make()
        self.assertEqual((list(pack["entries"]), left_out), (["birds_by_id", "birds_list"], {}))
        self.assertEqual(build.written(pack), build.written(make()[0]))
        more = make({**GOOD, "c.yaml": tool("/nests")})
        self.assertEqual(more, (pack, {"files not on the list": 1}), "a file that is not on the list is left out and counted")

    def test_p2_each_operation_has_one_file(self):
        self.refused(["birds_by_id"], files={"a.yaml": GOOD["a.yaml"]})
        self.refused(["birds_list"], files={**GOOD, "c.yaml": GOOD["a.yaml"]})
        config = "providers/primary/config/"
        for place, value in [("method", "HEAD"), ("path", "/bird"), ("base_url", "https://other.example.test/v1")]:
            with self.subTest(place):
                self.refused(["birds_list"], files=changed(config + place, value))

    def test_p5_a_name_is_used_once(self):
        self.refused(["Birds_List"], operations=[OPERATIONS[0], (*OPERATIONS[1][:3], "Birds_List")])

    def test_p6_a_service_is_complete(self):
        self.refused(["birds"], services={"other": SERVICE})
        self.refused(["birds", "interval_ms"], services={"birds": {**SERVICE, "interval_ms": ""}})

    def test_p7_the_lists_decide_what_a_file_may_not(self):
        pack, _ = make()
        entry, file = pack["entries"]["birds_list"], yaml.safe_load(pack["files"]["birds_list"])
        primary = file["providers"]["primary"]
        self.assertEqual((file["name"], file["attribution"]), ("birds_list", "Source: Birds"))
        self.assertEqual(file["metadata"], {"read_only": True})
        self.assertEqual((primary["rate_limit"], primary["timeout"]), ({"interval_ms": 2000}, 15))
        self.assertEqual(primary["config"]["headers"], {"accept": "application/json"})
        self.assertEqual((primary["config"]["base_url"], primary["config"]["path"]), (HOST, "/v1/birds"))
        self.assertEqual((entry["origin"], entry["path"]), (HOST, "/v1/birds"))
        self.assertEqual((entry["query"], entry["fixed_query"]), (["q"], [["size", "10"]]))
        self.assertEqual((entry["headers"], entry["shorten"]), ([["accept", "application/json"]], "allowed"))

    def test_p8_what_is_not_known_stops_the_build(self):
        primary = "providers/primary"
        for place, value in [
            ("webhook", {}), ("auth", {"key": "env:TOKEN"}), (f"{primary}/config/save_file", True),
            ("providers/fallback", {}), (f"{primary}/service", "graphql"),
            (f"{primary}/config/params", {"key": "{env.TOKEN}"}), (f"{primary}/config/params", {"key": "a{q}"}),
        ]:
            with self.subTest(place, value=value):
                self.refused(["a.yaml"], files=changed(place, value))

    def test_p8b_an_input_that_is_never_sent_stops_the_build(self):
        files = changed("providers/primary/config/headers", {"x-lang": "{lang}"})
        files["a.yaml"]["schema"]["input"]["properties"]["lang"] = {"type": "string"}
        self.refused(["birds_list", "lang"], files=files)

    def test_p8d_a_part_of_the_path_without_an_input_stops_the_build(self):
        files = copy.deepcopy(GOOD)
        files["b.yaml"]["schema"]["input"]["properties"] = {}
        self.refused(["birds_by_id", "id"], files=files)

    def test_p8c_only_a_named_optional_header_input_is_left_out(self):
        files = changed("providers/primary/config/headers", {"X-Lang": "{lang}"})
        inputs = files["a.yaml"]["schema"]["input"]
        inputs["properties"]["lang"] = {"type": "string"}
        named = {"birds": {**SERVICE, "headers_left_out": "x-lang"}}
        self.assertEqual(make(files, services=named), (make()[0], {"input for the header x-lang": 1}))
        self.refused(["birds", "x-lang"], services=named)
        inputs["required"] = ["lang"]
        self.refused(["birds_list", "lang"], files=files, services=named)

    def test_p9_a_credited_tool_says_where_its_credit_goes(self):
        output = yaml.safe_load(make()[0]["files"]["birds_list"])["schema"]["output"]
        self.assertEqual((output["properties"]["attribution"], output["additionalProperties"]), ({"type": "string"}, True))
        plain, _ = make(services={"birds": {**SERVICE, "credit": ""}})
        self.assertNotIn("attribution", yaml.safe_load(plain["files"]["birds_list"]))

    def test_p10_the_pack_has_a_limit(self):
        self.assertEqual(build.MAX_BYTES, 2 * 1024 * 1024)
        large, _ = make(changed("description", "a" * build.MAX_BYTES))
        with self.assertRaisesRegex(build.Refused, "2097152"):
            build.written(large)

    def test_p14_a_fixed_query_value_must_be_a_reviewed_one(self):
        for field, value in [("api_key", "abc123"), ("size", "abc123")]:
            with self.assertRaises(build.Refused) as caught:
                make(changed("providers/primary/config/params", {"q": "{q}", "size": "10", field: value}))
            told = str(caught.exception)
            self.assertTrue("birds_list" in told and field in told, told)
            self.assertNotIn("abc123", told)

    def test_p15_only_reading_methods(self):
        files = changed("providers/primary/config/method", "POST")
        listed = [("birds", "POST", "/v1/birds", "birds_list"), OPERATIONS[1]]
        self.refused(["birds_list", "POST", "GET or HEAD"], files=files, operations=listed)
        pack, left_out = make({**GOOD, "c.yaml": files["a.yaml"]})
        self.assertEqual((pack, left_out), (make()[0], {"files not on the list": 1}))

    def test_p17_an_input_from_another_file_gets_our_definition(self):
        def document(one, two):
            return {"paths": {"/birds": {"parameters": [one], "get": {"parameters": [own, two], "summary": "Birds"}}}}

        own = {"$ref": "#/components/parameters/q"}
        limit, sort = list(build.OUTSIDE)[2:]
        made = build.joined(document({"$ref": f"{HOST}/{limit}"}, {"$ref": f"{HOST}/{sort}"}))
        self.assertEqual(made, (document(build.OUTSIDE[limit], build.OUTSIDE[sort]), 2))
        for other in [f"{HOST}/{limit}s", f"{HOST}/other.yaml#/components/parameters/limit"]:
            with self.subTest(other), self.assertRaisesRegex(build.Refused, "no definition"):
                build.joined(document(own, {"$ref": other}))

    def test_p16_a_malformed_hash_line_is_refused(self):
        old, _ = make()
        for line in ["birds_list", "birds_list 11", f"birds_list {'g' * 64}", f"birds_list {'1' * 64} more"]:
            with self.subTest(line), self.assertRaises(build.Refused):
                build.with_hashes(old, f"HASH {line}\n")

    def test_p12_a_changed_tool_loses_its_hash_until_it_is_filled_in(self):
        one, two, three, four = (digit * 64 for digit in "1234")
        old, _ = make()
        filled = build.with_hashes(old, f"HASH birds_list {one}\nHASH birds_by_id {two}\n")
        self.assertEqual([e["definition"] for e in filled["entries"].values()], [two, one])
        laid_out = {name: json.dumps(yaml.safe_load(text)) for name, text in filled["files"].items()}
        same, _ = make(old={**filled, "files": laid_out})
        self.assertEqual(same["entries"], filled["entries"], "another layout is no change")
        new, _ = make(changed("description", "Now something else."), old=filled)
        self.assertEqual([e["definition"] for e in new["entries"].values()], [two, ""])
        again = build.with_hashes(new, f"HASH birds_list {three}\nHASH birds_by_id {four}\n")
        self.assertEqual([e["definition"] for e in again["entries"].values()], [two, three])
        with self.assertRaisesRegex(build.Refused, "birds_other"):
            build.with_hashes(new, f"HASH birds_other {one}\n")


class Lists(unittest.TestCase):
    def test_l1_over_a_thousand_tools_each_with_its_own_name(self):
        operations = build.operations()
        self.assertGreaterEqual(len(operations), 1001)
        self.assertEqual(len({name.lower() for *_, name in operations}), len(operations))
        self.assertEqual(len({row[:3] for row in operations}), len(operations))

    def test_l3_every_service_is_described(self):
        used, services = {row[0] for row in build.operations()}, build.services()
        self.assertEqual(used, set(services))
        for name, row in services.items():
            for field in ("base", "interval_ms", "limit_group", "shorten", "licence", "source"):
                self.assertTrue(row[field], f"{name}: {field}")

    def test_l4_no_service_is_asked_more_often_than_it_allows(self):
        hosts, limits = collections.defaultdict(dict), {}
        for row in build.services().values():
            host = row["base"].split("/")[2]
            group = hosts[row["limit_group"]]
            group[host] = max(group.get(host, 0), int(row["interval_ms"]))
            if row["limit_per_hour"]:
                limits[row["limit_group"]] = int(row["limit_per_hour"])
        self.assertTrue(limits)
        for group, limit in limits.items():
            self.assertLessEqual(sum(3_600_000 / ms for ms in hosts[group].values()), limit, group)

    def again(self, pack):
        """`pack` made once more from its own tool texts and the lists."""
        with tempfile.TemporaryDirectory() as folder:
            for name, text in pack["files"].items():
                (pathlib.Path(folder) / f"{name}.yaml").write_text(text, encoding="utf-8")
            operations = [row for row in build.operations() if row[3] in pack["entries"]]
            return build.build(pathlib.Path(folder), operations, build.services(), pack)

    def test_l5_the_entries_follow_from_the_tool_texts_in_the_pack(self):
        """This does not show where the texts came from. Words changed in a text leave its entry as it is: the hash
        row in src/demo/check_tests.rs finds those."""
        shipped = json.loads(build.PACK.read_text(encoding="utf-8"))
        made, left_out = self.again(shipped)
        self.assertEqual((build.written(made), left_out), (build.PACK.read_text(encoding="utf-8"), {}))

        name = min(shipped["entries"])
        one = {part: {name: shipped[part][name]} for part in ("entries", "files")}
        self.assertEqual(self.again(one), (one, {}), "premise")
        entry, text = copy.deepcopy(one), copy.deepcopy(one)
        entry["entries"][name]["query"].append("added")
        self.assertNotEqual(self.again(entry)[0], entry, "an entry changed without its text")
        tool = yaml.safe_load(text["files"][name])
        tool["providers"]["primary"]["config"].setdefault("params", {})["added"] = "{added}"
        tool["schema"]["input"]["properties"]["added"] = {"type": "string"}
        text["files"][name] = yaml.safe_dump(tool, sort_keys=False, allow_unicode=True, width=1000)
        self.assertNotEqual(self.again(text)[0], text, "a text changed without its entry")


if __name__ == "__main__":
    unittest.main()
