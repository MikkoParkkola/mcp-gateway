#!/usr/bin/env python3
"""Wiring checks for the 3.5 release pipeline: every network wait is bounded,
and the MCP Registry listing runs from release.yml, not from the CI run.

Stdlib only; run from anywhere: python3 scripts/release/test_release_pipeline.py
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = (ROOT / ".github/workflows/ci.yml").read_text()
RELEASE = (ROOT / ".github/workflows/release.yml").read_text()


def job_block(text: str, name: str) -> str:
    """The text of one top-level job, from its key to the next job key."""
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, re.S | re.M)
    if not m:
        raise AssertionError(f"job {name} not found")
    return m.group(1)


def step_block(job: str, step_name: str) -> str:
    """The text of one step, from its `- name:` line to the next step."""
    m = re.search(rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)", job, re.S | re.M)
    if not m:
        raise AssertionError(f"step {step_name} not found")
    return m.group(1)


class CosignBounds(unittest.TestCase):
    def test_every_cosign_verify_has_a_timeout(self):
        # Real invocations only: comment lines and quoted messages are skipped.
        code = "\n".join(
            line for line in (CI + RELEASE).splitlines() if not line.lstrip().startswith("#")
        )
        # The flag sits on the command's own line, so the check reads one line.
        calls = re.findall(r"(?:^|(?<=\s))cosign verify(?:-attestation)?\b[^\n]*", code)
        self.assertEqual(len(calls), 5, calls)
        for call in calls:
            self.assertIn("--timeout 2m", call, call)

    def test_every_cosign_verify_discards_stdout(self):
        # verify-attestation prints the whole SBOM (about 3 MB, one line); in a
        # job log that stalled the Docker job to its limit. Errors go to stderr.
        code = "\n".join(
            line for line in (CI + RELEASE).splitlines() if not line.lstrip().startswith("#")
        ).replace("\\\n", " ")
        calls = re.findall(r"cosign verify(?:-attestation)? --[^\n]*?(?=&&|;\s*then|\n)", code)
        self.assertEqual(len(calls), 5, calls)
        for call in calls:
            self.assertIn("> /dev/null", call, call)

    def test_verify_steps_are_bounded_and_retry_at_most_twice(self):
        docker = job_block(CI, "docker")
        for name in (
            "Verify the release signature + SBOM attestation",
            "Verify the full variant's signature + SBOM attestation",
        ):
            step = step_block(docker, name)
            self.assertRegex(step, r"timeout-minutes: (?:[1-9]|1[0-5])\n", name)
            self.assertRegex(step, r"for attempt in 1 2 3", name)
            self.assertRegex(step, r"exit 1", name)

    def test_docker_job_has_a_job_timeout(self):
        m = re.search(r"^    timeout-minutes: (\d+)$", job_block(CI, "docker"), re.M)
        self.assertIsNotNone(m, "docker job has no timeout-minutes")
        self.assertLessEqual(int(m.group(1)), 90)


class RegistryJob(unittest.TestCase):
    def test_registry_publish_left_the_ci_run(self):
        self.assertNotIn("publish-mcp-registry:", CI)
        self.assertNotIn("mcp-publisher", CI)

    def test_registry_job_lives_in_release(self):
        job = job_block(RELEASE, "publish-mcp-registry")
        self.assertRegex(job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotIn("needs: docker", job)

    def test_registry_job_is_stable_only(self):
        job = job_block(RELEASE, "publish-mcp-registry")
        # A version with a hyphen is a prerelease: nothing is listed for it.
        self.assertRegex(job, r"if: .*!contains\(.*'-'\)")

    def test_registry_job_waits_for_the_image_tag_on_ghcr(self):
        job = job_block(RELEASE, "publish-mcp-registry")
        self.assertIn("imagetools inspect", job)
        self.assertIn("cosign verify --timeout 2m", job.replace("\\\n", " ").replace("  ", " "))

    def test_every_network_call_in_the_registry_job_is_bounded(self):
        job = job_block(RELEASE, "publish-mcp-registry")
        for line in job.replace("\\\n", " ").splitlines():
            if re.search(r"\bcurl\b", line):
                self.assertRegex(line, r"--max-time \d+", line)

    def test_registry_job_checks_the_listing_after_publish(self):
        job = job_block(RELEASE, "publish-mcp-registry")
        publish = job.index("mcp-publisher publish")
        readback = job.rindex("registry-readback.jq")
        self.assertLess(publish, readback)
        self.assertIn("registry.modelcontextprotocol.io/v0.1/servers/", job)


class ServerJson(unittest.TestCase):
    def setUp(self):
        self.server = json.loads((ROOT / "server.json").read_text())

    def test_lists_every_install_route(self):
        routes = {(p["registryType"], p["identifier"].split(":")[0]) for p in self.server["packages"]}
        self.assertEqual(
            routes,
            {
                ("oci", "ghcr.io/mikkoparkkola/mcp-gateway"),
                ("npm", "@mikkoparkkola/mcp-gateway"),
                ("cargo", "mcp-gateway"),
            },
        )

    def test_description_is_plain_and_within_the_limit(self):
        desc = self.server["description"]
        self.assertLessEqual(len(desc), 100)
        self.assertNotIn("Meta-MCP", desc)

    def test_npm_and_cargo_ownership_markers(self):
        npm = json.loads((ROOT / "npm/package.json").read_text())
        self.assertEqual(npm["mcpName"], self.server["name"])
        readme = (ROOT / "README.md").read_text()
        self.assertIn(f"mcp-name: {self.server['name']}", readme)


@unittest.skipUnless(shutil.which("jq"), "jq not installed")
class RegistryJq(unittest.TestCase):
    def jq(self, program: str, doc: dict, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["jq", *args, "-f", str(ROOT / "scripts/release" / program), "/dev/stdin"],
            input=json.dumps(doc), capture_output=True, text=True,
        )

    def test_listing_stamps_every_package(self):
        server = json.loads((ROOT / "server.json").read_text())
        out = self.jq("registry-listing.jq", server, "-c", "--arg", "version", "9.9.9",
                      "--arg", "image", "ghcr.io/o/r:9.9.9")
        self.assertEqual(out.returncode, 0, out.stderr)
        doc = json.loads(out.stdout)
        self.assertEqual(doc["version"], "9.9.9")
        for p in doc["packages"]:
            if p["registryType"] == "oci":
                self.assertEqual(p["identifier"], "ghcr.io/o/r:9.9.9")
                self.assertNotIn("version", p)
            else:
                self.assertEqual(p["version"], "9.9.9")

    def response(self, version="9.9.9", digest="sha256:abc"):
        return {"server": {"name": "io.github.MikkoParkkola/mcp-gateway", "version": version,
                "packages": [
                    {"registryType": "oci", "identifier": f"ghcr.io/mikkoparkkola/mcp-gateway:{version}@{digest}"},
                    {"registryType": "npm", "identifier": "@mikkoparkkola/mcp-gateway", "version": version},
                    {"registryType": "cargo", "identifier": "mcp-gateway", "version": version}]}}

    def readback(self, doc):
        return self.jq("registry-readback.jq", doc, "-e", "--arg", "version", "9.9.9",
                       "--arg", "digest", "sha256:abc").returncode

    def test_readback_accepts_the_released_version(self):
        self.assertEqual(self.readback(self.response()), 0)

    def test_readback_rejects_a_stale_or_short_listing(self):
        # The programs must exist and accept the good sample first, so a
        # missing file (jq exits non-zero) cannot pass the rejections below.
        self.assertTrue((ROOT / "scripts/release/registry-readback.jq").is_file())
        self.assertEqual(self.readback(self.response()), 0)
        self.assertNotEqual(self.readback(self.response(version="9.9.8")), 0)
        self.assertNotEqual(self.readback(self.response(digest="sha256:other")), 0)
        short = self.response()
        short["server"]["packages"].pop()
        self.assertNotEqual(self.readback(short), 0)


if __name__ == "__main__":
    unittest.main()
