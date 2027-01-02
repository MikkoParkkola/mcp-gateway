# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The demo's pack is made from finished tool files and two reviewed lists, and from nothing else. Rows P use small
made-up lists; rows L read the lists the program ships with."""

import collections
import copy
import hashlib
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
        for place, value in [("method", "HEAD"), ("path", "/bird"), ("base_url", f"{HOST}/v2")]:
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

    def test_p23_an_answer_that_is_no_object_stands_beside_its_credit(self):
        for answer in [{"type": "array", "items": {"type": "string"}}, {"type": ["object", "null"]}, {"anyOf": []}]:
            with self.subTest(answer):
                files = changed("schema/output", answer)
                output = yaml.safe_load(make(files)[0]["files"]["birds_list"])["schema"]["output"]
                self.assertEqual(output, {
                    "type": "object", "properties": {"results": answer, "attribution": {"type": "string"}},
                    "additionalProperties": True,
                })
                plain, _ = make(files, services={"birds": {**SERVICE, "credit": ""}})
                self.assertEqual(yaml.safe_load(plain["files"]["birds_list"])["schema"]["output"], answer)

    def test_p24_a_tool_that_would_stop_the_start_is_refused(self):
        file = yaml.safe_load(make()[0]["files"]["birds_list"])
        build.loadable(file)
        credit = {"type": "object", "properties": {"attribution": {"type": "string"}}}
        pace = {"primary": {"rate_limit": {"interval_ms": 600_001}}}
        for words, fault in [
            ("no place for the credit", {"schema": {"output": {**credit, "type": "array"}}}),
            ("no place for the credit", {"schema": {"output": {"type": "object"}}}),
            ("no place for the credit", {"attribution": " "}),
            ("its pace of 600001 ms", {"providers": pace}),
            ("small letters", {"name": "Birds"}),
        ]:
            with self.subTest(fault), self.assertRaisesRegex(build.Refused, words):
                build.loadable({**file, **fault})

    def test_p10_the_pack_has_a_limit_for_the_program_and_one_for_the_download(self):
        self.assertEqual((build.MAX_BYTES, build.MAX_PACKED_BYTES), (4_194_304, 262_144))
        large = {"files": "a" * build.MAX_BYTES}
        with self.assertRaisesRegex(build.Refused, "the pack has 41943[0-9]+ bytes, more than 4194304"):
            build.written(large)
        # Words that do not repeat, so that packing them gains little.
        words = "".join(hashlib.sha256(str(at).encode()).hexdigest() for at in range(8000))
        self.assertLess(len(words), build.MAX_BYTES)
        with self.assertRaisesRegex(build.Refused, "the pack has [0-9]+ bytes when packed, more than 262144"):
            build.written({"files": words})
        self.assertEqual(build.packed(b"birds"), build.packed(b"birds"))

    def test_p14_a_fixed_query_value_must_be_a_reviewed_one(self):
        for field, value in [("api_key", "abc123"), ("size", "abc123")]:
            with self.assertRaises(build.Refused) as caught:
                make(changed("providers/primary/config/params", {"q": "{q}", "size": "10", field: value}))
            told = str(caught.exception)
            self.assertTrue("birds_list" in told and field in told, told)
            self.assertNotIn("abc123", told)

    def test_p23_the_answer_is_json_and_its_form_is_no_input(self):
        place = "providers/primary/config/params"
        for name, values, sent in [
            ("f", ["json", "html"], "json"), ("mimeType", ["text/csv", "application/json"], "application/json"),
            ("format", ["raw", "geojson"], "geojson"), ("format", ["geojson", "json"], "json"), ("format", None, "json"),
        ]:
            with self.subTest(name=name, values=values):
                files = changed(place, {"q": "{q}", "size": "10", name: f"{{{name}}}"})
                inputs = files["a.yaml"]["schema"]["input"]
                inputs["properties"][name] = {"type": "string", **({"enum": values} if values else {"default": "json"})}
                inputs["required"] = [name, "q"]
                pack, _ = make(files)
                held, entry = yaml.safe_load(pack["files"]["birds_list"]), pack["entries"]["birds_list"]
                self.assertEqual((list(held["schema"]["input"]["properties"]), held["schema"]["input"]["required"]), (["q"], ["q"]))
                self.assertEqual(held["providers"]["primary"]["config"]["params"][name], sent)
                self.assertEqual((entry["query"], dict(entry["fixed_query"])), (["q"], {"size": "10", name: sent}))
                again = make({**files, "a.yaml": held})[0]["entries"]["birds_list"]
                self.assertEqual(again["fixed_query"], entry["fixed_query"], "made again from its own text")
                for other in [{"enum": ["raw", "xml"]}, {}, {"default": "yyyy-mm-dd"}]:
                    inputs["properties"][name] = {"type": "string", **other}
                    self.refused(["birds_list", name, "no JSON"], files=files)
        for schema in [{"type": "string", "enum": ["json", "csv"]}, {"type": "array", "items": {"enum": ["XML"]}}]:
            with self.subTest("under another name", schema=schema):
                self.refused(["birds_list", "q", "not JSON"], files=changed("schema/input/properties/q", schema))

    def test_p15_only_reading_methods(self):
        files = changed("providers/primary/config/method", "POST")
        listed = [("birds", "POST", "/v1/birds", "birds_list"), OPERATIONS[1]]
        self.refused(["birds_list", "POST", "GET or HEAD"], files=files, operations=listed)
        pack, left_out = make({**GOOD, "c.yaml": files["a.yaml"]})
        self.assertEqual((pack, left_out), (make()[0], {"files not on the list": 1}))

    def description(self, *inputs, servers=None):
        """A service's description with `inputs` on its operation, and `servers` at each place that can have them."""
        more = {} if servers is None else {"servers": servers}
        flag = {"name": "flag", "in": "query", "schema": {"type": "object"}}
        return {
            "components": {"parameters": {"q": {"name": "q", "in": "query"}, "flag": flag}}, **more,
            "paths": {"/birds": {"parameters": [], "get": {"parameters": list(inputs), **more}, **more}, "/nests": {}},
        }

    def test_p17_an_input_from_another_file_gets_our_definition(self):
        own = {"$ref": "#/components/parameters/q"}
        limit, sort = list(build.OUTSIDE)[2:]
        made, done = build.joined(
            self.description(own, {"$ref": f"{HOST}/{limit}"}, {"$ref": f"{HOST}/{sort}"}), HOST, ["/v1/birds"])
        ours = self.description(own, build.OUTSIDE[limit], build.OUTSIDE[sort])
        self.assertEqual((made["paths"], done), (ours["paths"], {"inputs written in": 2}))
        for other in [f"{HOST}/{limit}s", f"{HOST}/other.yaml#/components/parameters/limit"]:
            with self.subTest(other), self.assertRaisesRegex(build.Refused, "no definition"):
                build.joined(self.description({"$ref": other}), HOST, ["/v1/birds"])

    def test_p18_the_listed_address_is_the_only_server(self):
        other = self.description(servers=[{"url": "https://other.example.test"}])
        made, _ = build.joined(other, HOST, ["/v1/birds", "/v1/nests"])
        self.assertEqual(made, {**self.description(), "servers": [{"url": f"{HOST}/v1"}]})
        for listed in [["/v1/birds", "/v2/nests"], ["/v1/eggs"], ["/v1/birds", "/v1/eggs"]]:
            with self.subTest(listed), self.assertRaisesRegex(build.Refused, "one common start"):
                build.joined(self.description(), HOST, listed)
        files = {**GOOD, "c.yaml": tool("/nests")}
        files["c.yaml"]["providers"]["primary"]["config"]["base_url"] = "https://other.example.test"
        self.refused(["c.yaml", "other.example.test"], files=files)

    def test_p19_only_a_listed_optional_input_is_left_out(self):
        own, flag = ({"$ref": f"#/components/parameters/{name}"} for name in ("q", "flag"))
        row = ("/birds", "flag", "why")
        made, done = build.joined(self.description(own, flag), HOST, ["/birds"], [row])
        self.assertEqual(made["paths"], self.description(own)["paths"])
        self.assertEqual(done, {"flag left out of /birds": 1})
        needed = self.description({"name": "flag", "in": "query", "required": True})
        for document, told in [(needed, "flag is required"), (self.description(own), "no input flag")]:
            with self.subTest(told), self.assertRaisesRegex(build.Refused, told):
                build.joined(document, HOST, ["/birds"], [row])

    def test_p20_the_inputs_left_out_and_the_services_without_sign_in_are_these(self):
        self.assertEqual({(of, *row[:2]) for of, rows in build.LEFT_OUT.items() for row in rows}, {
            ("ca-geomet", "/collections/*/items", "vendorSpecificParameters"),
            ("nws", "/gridpoints/{wfo}/{x},{y}/forecast", "Feature-Flags"),
            ("nws", "/gridpoints/{wfo}/{x},{y}/forecast/hourly", "Feature-Flags"),
        })
        self.assertEqual(list(build.AUTH_DROPPED), ["nws"])
        self.assertIn("user-agent", build.pairs(build.services()["nws"]["headers"]))

    def test_p21_what_the_importer_adds_is_dropped_or_refused(self):
        config = "providers/primary/config"
        for place, value in [("auth", build.NO_AUTH), ("providers/primary/cost_per_call", 0)]:
            self.assertEqual(make(changed(place, value)), make(), place)
        self.refused(["a.yaml", "sign-in", "birds"], files=changed("auth", {**build.NO_AUTH, "required": True}))
        listed = [("nws", *row[1:]) for row in OPERATIONS]
        self.assertEqual(
            make(changed("auth", {"key": "env:TOKEN"}), operations=listed, services={"nws": SERVICE}), make())

        pack, _ = make(changed(f"{config}/styles", {"q": "commas"}))
        file = yaml.safe_load(pack["files"]["birds_list"])
        self.assertEqual(file["providers"]["primary"]["config"]["styles"], {"q": "commas"})
        self.refused(["a.yaml", "q", "repeat"], files=changed(f"{config}/styles", {"q": "repeat"}))

        files = copy.deepcopy(GOOD)
        files["b.yaml"]["schema"]["input"]["properties"] = {}
        files["b.yaml"]["providers"]["primary"]["config"]["static_params"] = {"id": "wren"}
        pack, _ = make(files)
        self.assertEqual(pack["entries"]["birds_by_id"]["path"], "/v1/birds/{id}")
        inputs = yaml.safe_load(pack["files"]["birds_by_id"])["schema"]["input"]
        self.assertEqual((inputs["properties"], inputs["required"]), (
            {"id": {"type": "string", "enum": ["wren"]}}, ["id"]))
        for fixed in [{"id": "a/b"}, {"other": "wren"}]:
            files["b.yaml"]["providers"]["primary"]["config"]["static_params"] = fixed
            self.refused(["b.yaml", *fixed], files=files)

    def test_p22_a_plain_word_is_read_as_the_program_reads_it(self):
        text = "{a: 2020-01-01, b: no, c: 12, d: 1.5, e: true, f: , g: 12:30, h: 1e3, i: '5', j: -3, k: on, l: ~}"
        self.assertEqual(build.yaml.load(text, build.LOADER), {
            "a": "2020-01-01", "b": "no", "c": 12, "d": 1.5, "e": True, "f": None, "g": "12:30", "h": 1000.0, "i": "5",
            "j": -3, "k": "on", "l": None,
        })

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
        row in src/demo/pack_tests.rs finds those."""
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

    def elsewhere(self, pack):
        """The tools of `pack` whose text or entry has another address than the two lists say, letter by letter."""
        services = build.services()
        listed = {name: (method, services[service]["base"] + path) for service, method, path, name in build.operations()}
        wrong = []
        for name, entry in pack["entries"].items():
            config = yaml.load(pack["files"][name], build.LOADER)["providers"]["primary"]["config"]
            of_text = (config["method"], config["base_url"] + config["path"])
            if not of_text == (entry["method"], entry["origin"] + entry["path"]) == listed[name]:
                wrong.append(name)
        return wrong

    def test_l6_each_tool_calls_the_listed_address(self):
        shipped = json.loads(build.PACK.read_text(encoding="utf-8"))
        self.assertEqual(self.elsewhere(shipped), [])
        name = min(shipped["entries"])
        text, entry = copy.deepcopy(shipped), copy.deepcopy(shipped)
        text["files"][name] = text["files"][name].replace("path: /", "path: /x", 1)
        entry["entries"][name]["path"] += "x"
        self.assertEqual((self.elsewhere(text), self.elsewhere(entry)), ([name], [name]), "one letter more")


if __name__ == "__main__":
    unittest.main()
