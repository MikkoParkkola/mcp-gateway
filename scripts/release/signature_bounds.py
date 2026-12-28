# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Time limits on signing, signature checks and the release jobs.

`SignatureBounds` is mixed into ReleaseBounds in test_check_tag_manifest.py, and
`MUTATIONS` joins the cases of test_workflow_wiring_mutations.py. Neither runs
from here.
"""

import os
import pathlib
import re
import subprocess
import tempfile

import yaml

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
# The mutation harness points this at its copy, as for the suite itself.
WORKFLOWS = pathlib.Path(os.environ.get("MCPGW_WORKFLOWS_DIR") or SCRIPTS.parent / ".github" / "workflows")

# cosign run as a command by a shell script, spelled `cosign` or `"$COSIGN"`;
# `"$verb"` is the bounded helper's own call. Text printed about it is no call.
SCRIPT_VERIFY = re.compile(
    r"""(?m)(?:^|&&|\|\||;|\$\(|!|\bif\b)[ \t]*"?\$?\{?(?:cosign|COSIGN)\}?"?[ \t]+(?:verify|"\$verb")""")

# The registry listing's check of the image it is about to name.
REGISTRY_CHECK = (
    'scripts/release/cosign-verify.sh verify --certificate-oidc-issuer "${ISSUER}" '
    '--certificate-identity "${SIGNER}" "${IMAGE%:*}@${DIGEST}"'
)


def shell_scripts():
    """{file name: text without comment lines} of the release and dev shell scripts."""
    return {path.name: re.sub(r"(?m)^\s*#.*$", "", path.read_text(encoding="utf-8"))
            for folder in ("release", "dev") for path in sorted((SCRIPTS / folder).glob("*.sh"))}


def verifying_scripts():
    """The scripts that run a cosign verify, themselves or through another one."""
    texts = shell_scripts()
    found = {name for name, text in texts.items() if SCRIPT_VERIFY.search(text)}
    while more := {name for name, text in texts.items()
                   if name not in found and any(f"/{known}" in text for known in found)}:
        found |= more
    return found


def parsed_jobs(workflow):
    try:
        return yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
    except yaml.YAMLError as error:
        raise AssertionError(f"{workflow} is not valid YAML: {error}") from error


class SignatureBounds:
    def test_the_docker_jobs_have_job_timeouts(self):
        # Exact: a leg took 10.5 minutes, so 45 is about four times that, and
        # 60 covers six SBOMs, signatures and a 15-minute verify. Raising
        # either is a decision, not a drift.
        for job, limit in (("docker-build", 45), ("docker-manifest", 60)):
            self.assertEqual(parsed_jobs("ci.yml")[job].get("timeout-minutes"), limit, f"ci.yml {job}")

    def test_every_step_that_verifies_a_signature_has_a_step_limit(self):
        # Directly or through a script: the scripts are found by what they run,
        # so a new one is covered without being listed here.
        scripts = verifying_scripts()
        self.assertIn("verify-release-assets.sh", scripts)
        self.assertIn("sign-release-assets.sh", scripts)
        seen, missing = 0, []
        for workflow in ("ci.yml", "release.yml"):
            for job, body in parsed_jobs(workflow).items():
                for step in body.get("steps") or []:
                    # `bash -n` parses a script and runs none of it.
                    ran = re.sub(r"(?m)^\s*(#|bash -n ).*$", "", str(step.get("run", "")))
                    if not (SCRIPT_VERIFY.search(ran) or any(f"/{name}" in ran for name in scripts)):
                        continue
                    seen += 1
                    limit = step.get("timeout-minutes")
                    if not isinstance(limit, int) or limit >= body.get("timeout-minutes", 360):
                        missing.append(f"{workflow} {job}: {step.get('name')!r}: step limit {limit}")
        self.assertGreaterEqual(seen, 11)
        self.assertEqual(missing, [], "a signature check without a step limit below its job's")

    def test_the_release_scripts_verify_only_through_the_bounded_helper(self):
        # The two Helm smoke tests use a local key and local registries, and one
        # of their verifies must fail: no retry there, but the same call limit.
        texts = shell_scripts()
        smokes = {"helm-supply-chain-smoke.sh", "helm-airgap-smoke.sh"}
        direct = {name for name, text in texts.items() if SCRIPT_VERIFY.search(text)}
        self.assertEqual(direct, {"cosign-verify.sh"} | smokes)
        self.assertEqual(len(SCRIPT_VERIFY.findall(texts["cosign-verify.sh"])), 1)
        self.assertRegex(texts["cosign-verify.sh"], r'cosign "\$verb" --timeout 2m ')
        for name in smokes:
            args = re.search(r"(?m)^(VERIFY\w*)=\(--timeout 2m ", texts[name])
            self.assertTrue(args, f"{name}: the verify arguments carry no --timeout 2m")
            calls = SCRIPT_VERIFY.findall(texts[name])
            self.assertEqual(len(calls), texts[name].count(f'"${{{args.group(1)}[@]}}"'), f"{name}: {calls}")
        for job in parsed_jobs("release.yml").values():
            for step in job.get("steps") or []:
                self.assertNotRegex(str(step.get("run", "")), SCRIPT_VERIFY, step.get("name"))

    def test_the_release_jobs_have_job_limits(self):
        # Exact, as for the docker jobs: raising one is a decision.
        found = parsed_jobs("release.yml")
        limits = {"build": 90, "release": 45, "publish": 30, "npm-publish": 15, "homebrew-update": 15}
        self.assertEqual({job: found[job].get("timeout-minutes") for job in limits}, limits)
        bounded = {s.get("name"): s["timeout-minutes"] for s in found["release"]["steps"] if "timeout-minutes" in s}
        self.assertEqual(bounded, {
            "Sign the binaries and write their SBOMs": 10,
            "Verify the draft release's assets": 10,
            "Verify the published release's assets": 10,
        })
        self.assertLessEqual(sum(bounded.values()) + 15, limits["release"], "the step limits no longer fit the job")

    def step_and_job_limit(self, workflow, job, name):
        body = parsed_jobs(workflow)[job]
        [step] = [s for s in body["steps"] if s.get("name") == name]
        return step["timeout-minutes"] * 60, body["timeout-minutes"] * 60

    def test_the_image_wait_fits_its_step(self):
        # In seconds: the 180-minute loop, one last round (two 60 s calls, a
        # 60 s sleep), imagetools 60, the digest download 120, and
        # cosign-verify.sh: three 120 s attempts, two 20 s waits.
        used = 180 * 60 + (60 + 60 + 60) + 60 + 120 + (3 * 120 + 2 * 20)
        step, job = self.step_and_job_limit("release.yml", "publish-mcp-registry", "Wait for CI to verify the release image")
        self.assertGreater(step, used, "release.yml: the image wait can outlast its step limit")
        self.assertGreater(job, step)

    def test_the_chart_publish_fits_its_step(self):
        # In seconds: one signature 120, cosign-verify.sh (three 120 s attempts,
        # two 20 s waits) and the wrong-identity loop, which is the same again.
        # The Helm calls carry no limit of their own and use what is left.
        used = 120 + 2 * (3 * 120 + 2 * 20)
        step, job = self.step_and_job_limit("ci.yml", "helm-chart-publish", "Publish, sign and verify the chart")
        self.assertGreater(step, used, "ci.yml: the chart publish can outlast its step limit")
        self.assertGreater(job, step)

    def test_the_tampered_copy_must_be_refused_for_its_content(self):
        [body] = [s["run"] for s in parsed_jobs("ci.yml")["binary-signing-rehearsal"]["steps"]
                  if s.get("name") == "A tampered copy is refused"]
        refusal = 'Error: error verifying bundle: matching bundle to payload: bundle="aa", payload="bb"'
        rows = (
            ("refused for its content", refusal, 1, True),
            ("verified", "", 0, False),
            ("timed out", "Error: context deadline exceeded", 1, False),
            ("no such file", "Error: open mcp-gateway: no such file or directory", 1, False),
        )
        for label, message, code, passes in rows:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                (root / "published").mkdir()
                (root / "published" / "mcp-gateway").write_text("binary")
                stub = root / "scripts" / "release" / "verify-release-assets.sh"
                stub.parent.mkdir(parents=True)
                stub.write_text(f"#!/bin/sh\necho '{message}' >&2\nexit {code}\n")
                stub.chmod(0o755)
                done = subprocess.run(["bash", "-e", "-c", body], cwd=root, capture_output=True, text=True,
                                      env={**os.environ, "NAME": "mcp-gateway", "VERSION": "4.0.0", "RUNNER_TEMP": tmp})
                self.assertEqual(done.returncode == 0, passes, done.stdout + done.stderr)


# (label, workflow, before, after); the suite must catch every one.
MUTATIONS = [
    ("registry-gate-skips-the-signature-on-what-the-tag-serves", "release.yml",
     '          scripts/release/cosign-verify.sh verify --certificate-oidc-issuer "${ISSUER}"',
     '          true verify --certificate-oidc-issuer "${ISSUER}"'),
    ("release-verifies-around-the-bounded-helper", "release.yml",
     "          scripts/release/verify-release-assets.sh published-final ",
     "          cosign verify-blob --bundle a b\n          scripts/release/verify-release-assets.sh published-final "),
    ("published-check-loses-its-step-limit", "release.yml",
     "        timeout-minutes: 10 # measured: as the draft check above\n", ""),
    ("release-job-limit-deleted", "release.yml", "    timeout-minutes: 45\n", ""),
    ("helm-smoke-loses-its-step-limit", "ci.yml", "        timeout-minutes: 5 # measured: 4 seconds\n", ""),
    ("tampered-copy-refused-for-any-reason", "ci.yml",
     "          grep -q 'matching bundle to payload' \"$RUNNER_TEMP/tampered.err\" \\\n", "          true \\\n"),
]
