#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Throwaway, never merged: why azure and kubernetes did not start, and
whether they start as `add` now writes them."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("crp", HERE / "check-registry-packages.py")
crp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crp)

FULL_IMAGE = "mirror.gcr.io/library/node:24"
KUBE = crp.START_FILES["kubernetes"]
FILE = next(iter(KUBE))


def talk(label, argv, name):
    """One session: initialize, then tools/list. Prints both ends of stderr."""
    print(f"\n===== {label}", flush=True)
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        timer = threading.Timer(90, lambda: subprocess.run(["docker", "rm", "-f", name], capture_output=True))
        timer.start()
        try:
            def send(msg):
                proc.stdin.write(json.dumps(msg).encode() + b"\n")
                proc.stdin.flush()

            def answer(wanted):
                for line in proc.stdout:
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        print("stdout, not JSON:", line[:200])
                        continue
                    if isinstance(msg, dict) and msg.get("id") == wanted:
                        return msg
                return None

            proc.stdin.write(crp.UNAUTHENTICATED_INITIALIZE + b"\n")
            proc.stdin.flush()
            first = answer(1)
            print("initialize:", json.dumps(first)[:300] if first else "no answer")
            if first and "result" in first:
                send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                tools = ((answer(2) or {}).get("result") or {}).get("tools", [])
                writers = [t["name"] for t in tools if not (t.get("annotations") or {}).get("readOnlyHint")]
                print(f"tools: {len(tools)}; not marked read-only: {writers}")
                print("names:", ", ".join(sorted(t["name"] for t in tools))[:1500])
        except OSError as e:
            print("pipe closed:", e.__class__.__name__)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            timer.cancel()
            print("exit code:", proc.wait(timeout=30))
            err.seek(0)
            text = err.read().decode(errors="replace")
            print(f"stderr, {len(text)} characters, start:\n{text[:1500]}")
            if len(text) > 1500:
                print(f"stderr, end:\n{text[-500:]}")
            sys.stdout.flush()


def probe(label, volume, command, env, image=None):
    name = f"probe-{uuid.uuid4().hex[:10]}"
    argv = crp.docker_run("npm", volume, command, name=name, interactive=True, offline=True, env=env)
    if image:
        argv[argv.index(crp.IMAGE["npm"])] = image
    talk(label, argv, name)


def volume_with(package):
    volume = f"probe-{uuid.uuid4().hex[:10]}"
    subprocess.run(["docker", "volume", "create", volume], check=True, capture_output=True)
    subprocess.run(["docker", "run", *crp.BASE_FLAGS, "--user", "0:0", "--cap-add", "CHOWN", "--network", "none",
                    "-v", f"{volume}:/work", crp.IMAGE["npm"], *crp.SETUP_COMMAND], check=True)
    prime = ["npm", "exec", "--yes", "--package", package, "--", "/usr/bin/true"]
    subprocess.run(crp.docker_run("npm", volume, prime, name=f"prime-{volume}"), check=True)
    return volume


def write(volume, path):
    argv = crp.docker_run("npm", volume, [*crp.WRITE_FILE, path], name=f"file-{uuid.uuid4().hex[:10]}", interactive=True, offline=True)
    subprocess.run(argv, input=KUBE[path].encode(), check=True)


def main():
    entries = {e["name"]: e for e in crp.parse_entries(crp.read_source(crp.DEFAULT_SOURCE))}
    records = json.loads(crp.DEFAULT_INTEGRITY.read_text())
    failed = False
    print("===== the real start check, for the two entries only")
    for name in ("azure", "kubernetes"):
        plan = crp.classify(entries[name])
        failure, skip = crp.start_one(entries[name], plan, records[plan[0]][crp.record_key(*plan)])
        print(f"FAIL {name}: {failure or skip}" if failure or skip else f"PASS {name}", flush=True)
        failed |= bool(failure or skip)

    def offline(name):
        _, pkg, version = crp.classify(entries[name])
        return f"{pkg}@{version}", ["npx", "--offline", "-y", f"{pkg}@{version}", *crp.launch_args(entries[name])]

    package, azure = offline("azure")
    volume = volume_with(package)
    env = crp.START_ENV["azure"]
    no_icu_setting = {k: v for k, v in env.items() if not k.startswith("DOTNET_")}
    probe("azure, slim image, without the ICU setting", volume, azure, no_icu_setting)
    probe("azure, slim image, as add writes it", volume, azure, env)
    probe("azure, full image, without the ICU setting", volume, azure, no_icu_setting, FULL_IMAGE)
    print("\n===== ICU libraries present")
    for image in (crp.IMAGE["npm"], FULL_IMAGE, "mirror.gcr.io/library/ubuntu:24.04"):
        print(image, flush=True)
        subprocess.run(["docker", "run", "--rm", image, "sh", "-c", "ldconfig -p | grep -c libicuuc || true"])
    print("this machine", flush=True)
    subprocess.run("ldconfig -p | grep -c libicuuc || true", shell=True)

    package, kube = offline("kubernetes")
    volume = volume_with(package)
    probe("kubernetes, as add writes it, no file", volume, kube, {})
    write(volume, FILE)
    probe("kubernetes, settings file, no kubeconfig", volume, [*kube, FILE], {})
    write(volume, "/work/.kube/config")
    probe("kubernetes, settings file and kubeconfig", volume, [*kube, FILE], {})
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
