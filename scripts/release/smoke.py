#!/usr/bin/env python3
"""Download and exercise the published native helper without enrollment.

  smoke.py TARGET            # tagged pipeline: registry download, integrity, native run
  smoke.py --local HELPER    # branch pipeline: the native run only, for a local build
"""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

from build import executable_name
from publish import DESKTOP_CONTRACTS, GitHub, PublishError, SHA_PATTERN, TAG_PATTERN, release_contracts, require, source_abi, validate_archive

WINDOWS = platform.system() == "Windows"
if WINDOWS:
    import windows_pipe


def control_request(control, line):
    """One control line to the helper and its reply; raises NotReady (Windows) or
    a missing/refused socket (Unix) while the helper is starting."""
    if WINDOWS:
        reply, owner, allowed = windows_pipe.request(str(control), line)
        return reply, "control pipe owned by " + owner + ", DACL grants only " + ", ".join(allowed)
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(2)
        conn.connect(str(control))
        conn.sendall(line)
        with conn.makefile("rb") as stream:
            return stream.readline(1024 * 1024), "control socket"


def starting_errors():
    if WINDOWS:
        return (windows_pipe.NotReady,)
    return (FileNotFoundError, ConnectionRefusedError)


def exercise(executable, version, scratch):
    """Runs the helper natively: --version, then serve with scratch state, status
    over the private control IPC, and owner shutdown. Returns the evidence."""
    reported = subprocess.run([str(executable), "--version"], capture_output=True, text=True, timeout=15)
    expected = "noli-mesh " + version if version else None
    require(reported.returncode == 0 and (reported.stdout.strip() == expected if expected else reported.stdout.startswith("noli-mesh ")),
            "Executable version mismatch")
    # The helper creates its runtime directory itself: Python's mkdtemp ACL on
    # Windows also grants OWNER RIGHTS, which the helper's private check refuses.
    control = scratch / "run" / "control.sock"
    command = [str(executable), "serve", "--state-dir", str(scratch / "state"), "--control", str(control), "--ingress", str(scratch / "run" / "ingress.sock"), "--name", "Registry smoke", "--owner-stdin"]
    if WINDOWS and windows_pipe.elevated():
        # A service runner's token is elevated even for a non-admin account;
        # start the helper as Noli would, from a standard user's token.
        process = windows_pipe.StandardUserProcess(command)
        token = "a standard-user token (the runner's own is elevated)"
    else:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        token = "the smoke's own token"
    try:
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                # The helper's own static message, e.g. a refusal to run elevated.
                reason = process.stderr.read().decode("utf-8", "replace").strip()[:300]
                raise PublishError(f"Helper exited before control became ready (exit 0x{process.returncode & 0xffffffff:08x}): " + reason)
            try:
                reply, transport = control_request(control, b'{"op":"status"}\n')
                status = json.loads(reply)
                break
            except starting_errors():
                require(time.monotonic() < deadline, "Helper did not expose control")
                time.sleep(0.05)
        value = status.get("value", {})
        require(status.get("ok") is True and value.get("enabled") is False and value.get("state") == "disabled", "Helper did not start disabled")
        require(isinstance(value.get("instance_id"), str) and len(value["instance_id"]) == 64, "Helper identity is invalid")
        require(value.get("context_api") == 1, "Helper lacks the scoped context API")
        evidence = [reported.stdout.strip(), "helper started with " + token, "status over " + transport]
        if WINDOWS:
            require(windows_pipe.foreign_owner_refused("\\\\.\\pipe\\lsass"), "A foreign-owned pipe passed the owner check")
            evidence.append("foreign-owned pipe (LSA) refused by the owner check")
        process.stdin.close()
        require(process.wait(timeout=15) == 0, "Helper owner shutdown failed")
        if WINDOWS:
            require(not control.exists(), "Helper left its control key file behind")
            evidence.append("owner shutdown removed the control key file")
        return evidence
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def host():
    if platform.system() == "Darwin":
        return " on macOS " + platform.mac_ver()[0]
    if WINDOWS:
        return " on Windows " + platform.version()
    return ""


def scratch_directory():
    # Short private paths keep the macOS Unix-socket path within its limit.
    return tempfile.TemporaryDirectory(prefix="mesh-registry-", dir=None if WINDOWS else "/tmp")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--local":
        with scratch_directory() as td:
            evidence = exercise(Path(sys.argv[2]).resolve(), None, Path(td))
        print("Local helper native status and owner shutdown passed" + host() + ": " + "; ".join(evidence))
        return
    require(len(sys.argv) == 2, "Native target is required")
    target = sys.argv[1]
    native = platform.system().lower() + "-" + {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(platform.machine().lower(), "unknown")
    require(target == native, "Registry smoke requires the native target")
    tag = (os.environ.get("GITHUB_REF_NAME", "") if os.environ.get("GITHUB_REF_TYPE") == "tag" else "")
    commit = os.environ.get("GITHUB_SHA", "")
    require(TAG_PATTERN.fullmatch(tag) and SHA_PATTERN.fullmatch(commit), "Tagged source identity is required")
    client = GitHub(tag)
    base = ""
    combined = client.get_json(base + "manifest.json")
    require(combined and combined.get("source_commit") == commit and combined.get("tag") == tag
            and combined.get("contracts") == release_contracts(source_abi(Path(__file__).resolve().parents[2])), "Published source/contracts mismatch")
    manifests = [m for m in combined.get("artifacts", []) if m.get("target") == target]
    require(len(manifests) == 1, "Published native target is missing or duplicated")
    manifest = manifests[0]
    require(manifest.get("contracts") == DESKTOP_CONTRACTS, "Published desktop contracts mismatch")
    require(manifest.get("archive", {}).get("filename") == "noli-mesh-" + target + ".tar.gz", "Published archive filename mismatch")
    response = client.request("GET", base + manifest["archive"]["filename"])
    require(response is not None, "Published archive is missing")
    with response:
        archive = response.read()
    require(hashlib.sha256(archive).hexdigest() == manifest["archive"]["sha256"] and len(archive) == manifest["archive"]["size"], "Published archive checksum/size mismatch")
    validate_archive(archive, manifest)
    name = executable_name(target)
    with scratch_directory() as td:
        scratch = Path(td)
        executable = scratch / name
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            executable.write_bytes(tar.extractfile(name).read())
        executable.chmod(0o755)
        evidence = exercise(executable, tag[1:], scratch)
    print("Registry download, integrity, native status and owner shutdown passed: " + target + host() + ": " + "; ".join(evidence))


if __name__ == "__main__":
    try:
        main()
    except PublishError as error:
        print("Registry smoke failed: " + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print("Registry smoke failed; details withheld", file=sys.stderr)
        sys.exit(1)
