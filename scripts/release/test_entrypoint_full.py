# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The `-full` entrypoint, run as root against stub commands.

The tag-manifest tests read the script's text; these run it. `id`, `timeout`,
`apt-get`, `rm` and `setpriv` are shims on PATH, so the root branch runs on any
host without Docker, without root and without touching the host's apt state.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ENTRYPOINT = pathlib.Path(__file__).parents[2] / "docker" / "entrypoint-full.sh"

SHIMS = {
    "id": 'echo "${FAKE_UID:-0}"\n',
    # What a start without root execs directly.
    "mcp-gateway": 'echo "mcp-gateway $*" >> "$LOG"\n',
    # Record the ceiling it was given, then run the command it bounds.
    "timeout": 'echo "timeout $3" >> "$LOG"\nshift 3\nexec "$@"\n',
    "apt-get": 'echo "apt-get $*" >> "$LOG"\n'
    'case "$1" in update) exit "${APT_UPDATE_STATUS:-0}" ;; install) exit "${APT_INSTALL_STATUS:-0}" ;; esac\n',
    "rm": 'echo "rm $*" >> "$LOG"\n',
    # What the gateway would be started with, including a step's export.
    "setpriv": 'echo "setpriv $* STEP_VALUE=${STEP_VALUE:-}" >> "$LOG"\n',
}


class RootStart(unittest.TestCase):
    def run_entrypoint(self, script=ENTRYPOINT, **env):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        for name, body in SHIMS.items():
            shim = bin_dir / name
            shim.write_text("#!/bin/sh\n" + body)
            shim.chmod(0o755)
        log = tmp / "log"
        log.touch()
        full_env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "LOG": str(log),
            **env,
        }
        run = subprocess.run(
            ["sh", str(script), "--config", "/config.yaml"],
            env=full_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return run, log.read_text()

    def run_with_steps(self, steps):
        """The entrypoint against `steps` ({name: body}) as its drop-ins.

        A copy of the script with the drop-in directory swapped for a temp
        one: the real path is fixed in the image and is not a setting.
        """
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        dropins = tmp / "steps"
        dropins.mkdir()
        for name, body in steps.items():
            step = dropins / name
            step.write_text(body)
            step.chmod(0o755)
        script = tmp / "entrypoint-full.sh"
        text = ENTRYPOINT.read_text()
        self.assertIn("DROPIN_DIR=/docker-entrypoint.d\n", text)
        script.write_text(
            text.replace("DROPIN_DIR=/docker-entrypoint.d\n", f"DROPIN_DIR={dropins}\n")
        )
        return self.run_entrypoint(script)

    def test_a_steps_set_plus_e_does_not_leak_into_the_next_step(self):
        # MIK-8895 ENVSH: a sourced step that turns errexit off must not leave
        # it off, or the next step's failing command no longer stops the
        # container and the gateway starts after a failed step.
        run, log = self.run_with_steps(
            {
                "10-off.envsh": "set +e\n",
                "20-late.envsh": 'false\necho reached >> "$LOG"\ntrue\n',
            }
        )
        self.assertNotEqual(run.returncode, 0, "a failed step still started the gateway")
        self.assertNotIn("reached", log, "the step ran past its failing command")
        self.assertNotIn("setpriv", log, "the gateway started after a failed step")
        self.assertIn("running", run.stderr)
        self.assertIn("20-late.envsh", run.stderr, "the failing step is not named")

    def test_a_steps_set_plus_u_does_not_leak_into_the_next_step(self):
        run, log = self.run_with_steps(
            {
                "10-off.envsh": "set +u\n",
                "20-late.envsh": 'echo "$NOT_SET_ANYWHERE" > /dev/null\necho reached >> "$LOG"\n',
            }
        )
        self.assertNotEqual(run.returncode, 0, "an unset variable passed unnoticed")
        self.assertNotIn("reached", log)
        self.assertNotIn("setpriv", log)

    def test_a_step_that_exports_still_reaches_the_gateway(self):
        run, log = self.run_with_steps(
            {"10-env.envsh": 'export STEP_VALUE=from-step\n'}
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("STEP_VALUE=from-step", log, "the step's export did not reach the gateway")

    def test_declared_packages_are_installed_before_the_gateway(self):
        run, log = self.run_entrypoint(EXTRA_APT_PACKAGES="iproute2 jq=1.7.1-3")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("timeout 300", log, "the install runs under its ceiling")
        self.assertIn(
            "apt-get install -y --no-install-recommends iproute2 jq=1.7.1-3", log
        )
        self.assertLess(log.index("apt-get install"), log.index("setpriv"))

    def test_a_failed_install_stops_the_container(self):
        run, log = self.run_entrypoint(
            EXTRA_APT_PACKAGES="iproute2", APT_INSTALL_STATUS="100"
        )
        self.assertNotEqual(run.returncode, 0)
        self.assertNotIn("setpriv", log, "the gateway started without its packages")

    def test_a_failed_or_timed_out_update_stops_the_container(self):
        for status in ("100", "124"):
            with self.subTest(status=status):
                run, log = self.run_entrypoint(
                    EXTRA_APT_PACKAGES="iproute2", APT_UPDATE_STATUS=status
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn("apt-get install", log)
                self.assertNotIn("setpriv", log)

    def test_a_removal_suffix_in_the_package_list_is_refused(self):
        # apt-get install reads `name-` as "remove name": a declared list
        # could uninstall a package and still start the container.
        for value in ("wget-", "iproute2 curl-"):
            with self.subTest(value=value):
                run, log = self.run_entrypoint(EXTRA_APT_PACKAGES=value)
                self.assertNotEqual(run.returncode, 0, f"accepted {value!r}")
                self.assertNotIn("apt-get", log)
                self.assertNotIn("setpriv", log)
                self.assertIn("EXTRA_APT_PACKAGES", run.stderr)

    def test_hyphenated_debian_names_install_while_a_removal_is_refused(self):
        # The removal guard matches a TRAILING hyphen only: a pattern widened
        # to any hyphen would refuse real Debian names like these.
        run, log = self.run_entrypoint(
            EXTRA_APT_PACKAGES="libssl-dev python3-pip ca-certificates"
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(
            "apt-get install -y --no-install-recommends "
            "libssl-dev python3-pip ca-certificates",
            log,
        )
        run, log = self.run_entrypoint(EXTRA_APT_PACKAGES="pkg-")
        self.assertNotEqual(run.returncode, 0, "accepted 'pkg-'")
        self.assertNotIn("apt-get", log)

    def test_a_blank_package_list_installs_nothing(self):
        run, log = self.run_entrypoint(EXTRA_APT_PACKAGES="   ")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("apt-get", log, "a blank list ran apt")
        self.assertIn("setpriv", log)

    def test_without_root_the_packages_are_named_as_not_installed(self):
        run, log = self.run_entrypoint(FAKE_UID="10001", EXTRA_APT_PACKAGES="iproute2")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("EXTRA_APT_PACKAGES not installed", run.stderr)
        self.assertIn("needs root", run.stderr)
        self.assertNotIn("iproute2", run.stderr, "the list itself is printed")
        self.assertNotIn("apt-get", log)
        self.assertIn("mcp-gateway --config /config.yaml", log, "the start did not go on")

    def test_without_root_an_undeclared_or_blank_list_is_not_mentioned(self):
        for env in ({}, {"EXTRA_APT_PACKAGES": "  "}):
            with self.subTest(env=env):
                run, log = self.run_entrypoint(FAKE_UID="10001", **env)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertNotIn("EXTRA_APT_PACKAGES", run.stderr)
                self.assertIn("mcp-gateway --config /config.yaml", log)

    def test_the_gateway_runs_as_the_image_identity(self):
        run, log = self.run_entrypoint()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("setpriv --reuid=gateway --regid=gateway --init-groups mcp-gateway --config /config.yaml", log)

    def test_an_apt_option_in_the_package_list_is_refused(self):
        # `--simulate iproute2` makes apt exit 0 and install nothing, so the
        # container would start without the package it declared.
        for value in ("--simulate iproute2", "iproute2 -s", "-o=APT::Get::Simulate=1 x"):
            with self.subTest(value=value):
                run, log = self.run_entrypoint(EXTRA_APT_PACKAGES=value)
                self.assertNotEqual(run.returncode, 0, f"accepted {value!r}")
                self.assertNotIn("apt-get", log)
                self.assertNotIn("setpriv", log)
                self.assertIn("EXTRA_APT_PACKAGES", run.stderr)


class Healthcheck(unittest.TestCase):
    """Only the -full variant waits longer for its first answer: an install
    runs before the gateway starts there, and nowhere else."""

    def start_period(self, stage):
        dockerfile = (pathlib.Path(__file__).parents[2] / "Dockerfile").read_text()
        stages = dockerfile.split("\nFROM ")
        body = next(s for s in stages if s.split("\n", 1)[0].rstrip().endswith(f" AS {stage}"))
        found = [line for line in body.splitlines() if line.startswith("HEALTHCHECK")]
        self.assertEqual(len(found), 1, f"{stage}: {found}")
        return found[0].split("--start-period=")[1].split()[0]

    def test_the_default_image_keeps_its_start_period(self):
        self.assertEqual(self.start_period("runtime"), "5s")

    def test_the_full_variant_allows_for_its_install(self):
        self.assertEqual(self.start_period("runtime-full"), "60s")


if __name__ == "__main__":
    unittest.main()
