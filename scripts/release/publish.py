#!/usr/bin/env python3
"""Publish complete desktop helpers and mobile libraries as GitHub Release assets.

  publish.py             # tagged push pipeline: upload, verify, link the release
  publish.py --dry-run   # branch pipeline: validate the mobile candidates and
                         # print the upload plan; no network, token or tag
"""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import tempfile
import tarfile
import urllib.error
import urllib.request

from build import (GO_FLOOR, MACOS_MINIMUM, TARGETS, WINDOWS_MINIMUM, executable_name, macos_executable_minimum,
                   windows_executable_minimum)
import mobile


# Desktop archives contain no mobile library, so their mobile_c_abi is null.
DESKTOP_CONTRACTS = {"desktop_ipc": 1, "mesh_wire": 1, "state": 1, "mobile_c_abi": None}
DRY_RUN_VERSION = mobile.DRY_RUN_VERSION
RELEASE_DESCRIPTION = ("Desktop helpers (" + ", ".join(TARGETS) + "; minimum macOS "
                       + ", ".join(target + " " + minimum for target, minimum in MACOS_MINIMUM.items())
                       + "; minimum Windows "
                       + ", ".join(target + " " + minimum for target, minimum in WINDOWS_MINIMUM.items())
                       + ", i.e. Windows 10 or Windows Server 2016"
                       + ") and unsigned mobile libraries (iOS XCFramework: "
                       "ios-arm64, ios-arm64-simulator; Android AAR: arm64-v8a, x86_64) from one source commit. "
                       "manifest.json records every verified target, contract versions, toolchains and SHA-256 hashes. "
                       + mobile.SINGLE_GO_RUNTIME)


def release_contracts(abi):
    return {"desktop_ipc": 1, "mesh_wire": 1, "state": 1, "mobile_c_abi": abi}


TAG_PATTERN = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
JSON_LIMIT = 4 * 1024 * 1024


class PublishError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PublishError(message)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def parse_json(data, label):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, label + " contains duplicate JSON keys")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError):
        raise PublishError(label + " is not valid JSON") from None
    require(isinstance(value, dict), label + " must be a JSON object")
    return value


def read_file(path):
    try:
        require(path.is_file() and not path.is_symlink(), "Missing or unsafe release input")
        return path.read_bytes()
    except OSError:
        raise PublishError("Unable to read release input") from None


def check_digest(value, label):
    require(isinstance(value, str) and DIGEST_PATTERN.fullmatch(value), label + " has invalid SHA-256")


def check_blob(record, data, filename, label, size_required=True):
    require(isinstance(record, dict), label + " metadata is missing")
    require(record.get("filename") == filename, label + " filename does not match")
    check_digest(record.get("sha256"), label)
    require(hashlib.sha256(data).hexdigest() == record["sha256"], label + " SHA-256 mismatch")
    if size_required:
        require(type(record.get("size")) is int and record["size"] == len(data), label + " size mismatch")


def validate_archive(data, manifest):
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            require(len(names) == len(set(names)), "Archive contains duplicate paths")
            target = manifest.get("target")
            require(target in TARGETS, "Archive target is not a desktop target")
            helper = executable_name(target)
            for member in members:
                path = member.name
                require(not path.startswith("/") and ".." not in path.split("/"), "Archive contains unsafe paths")
                require(member.isfile() or member.isdir(), "Archive contains unsupported file types")
                require(path in (helper, "LICENSE", "sbom.spdx.json", "notices") or path.startswith("notices/"), "Archive contains unexpected paths")
            by_name = {member.name: member for member in members}
            for name in (helper, "LICENSE", "sbom.spdx.json"):
                require(name in by_name and by_name[name].isfile(), "Archive lacks a required file")
            require(by_name[helper].mode == 0o755, "Executable archive mode must be 0755")
            require(any(member.isfile() and member.name.startswith("notices/") for member in members), "Archive lacks dependency/toolchain notices")
            executable = archive.extractfile(by_name[helper]).read()
            sbom = archive.extractfile(by_name["sbom.spdx.json"]).read()
            check_blob(manifest.get("executable"), executable, helper, "Executable")
            if target in MACOS_MINIMUM:
                # Re-read from the bytes: the Mach-O must be this architecture and
                # declare exactly the source's minimum macOS, which the manifest repeats.
                require(manifest.get("minimum") == MACOS_MINIMUM[target]
                        and macos_executable_minimum(executable, TARGETS[target][1]) == MACOS_MINIMUM[target],
                        "Executable minimum macOS differs from " + MACOS_MINIMUM[target])
            elif target in WINDOWS_MINIMUM:
                # Likewise the PE header: this architecture's console executable,
                # whose subsystem version is exactly the source's minimum Windows.
                require(manifest.get("minimum") == WINDOWS_MINIMUM[target]
                        and windows_executable_minimum(executable, TARGETS[target][1]) == WINDOWS_MINIMUM[target],
                        "Executable minimum Windows differs from " + WINDOWS_MINIMUM[target])
            else:
                require("minimum" not in manifest, "Only macOS and Windows helpers declare a minimum OS")
            check_blob(manifest.get("sbom"), sbom, "sbom.spdx.json", "SBOM", size_required=False)
            sbom_json = parse_json(sbom, "SBOM")
            require(sbom_json.get("spdxVersion") == "SPDX-2.3", "SBOM must use SPDX 2.3")
            notices = manifest.get("notices")
            require(isinstance(notices, list) and notices, "Candidate notice inventory is missing")
            notice_names = []
            for notice in notices:
                require(isinstance(notice, dict), "Candidate notice metadata is invalid")
                name = notice.get("filename")
                require(isinstance(name, str) and name.startswith("notices/") and name in by_name and by_name[name].isfile(), "Candidate notice path is invalid")
                notice_names.append(name)
                check_blob(notice, archive.extractfile(by_name[name]).read(), name, "Notice")
            archived_notices = {member.name for member in members if member.isfile() and member.name.startswith("notices/")}
            require(len(notice_names) == len(set(notice_names)) and set(notice_names) == archived_notices, "Candidate notice inventory mismatch")
    except (tarfile.TarError, OSError, EOFError):
        raise PublishError("Unable to read candidate archive") from None


def source_abi(root):
    # The published mobile_c_abi is the source header's; never a typed-in number.
    # The header is read from the checkout, whose line endings are the client's:
    # Git for Windows' default core.autocrlf=true writes CRLF, which the
    # Packaged headers are checked as their exact published bytes.
    try:
        return mobile.header_abi(read_file(root / "bindings" / "c" / mobile.HEADER).replace(b"\r\n", b"\n"))
    except mobile.MobileError as error:
        raise PublishError(str(error)) from None


def load_candidates(root, tag, commit, version=None, desktop=True):
    """Validated (name, bytes) uploads ending with the manifest.json completion marker."""
    version = tag[1:] if version is None else version
    abi = source_abi(root)
    manifests = []
    files = []
    for target, (goos, goarch) in TARGETS.items() if desktop else ():
        directory = root / "dist" / target
        manifest_name = "manifest-" + target + ".json"
        archive_name = "noli-mesh-" + target + ".tar.gz"
        raw_manifest = read_file(directory / manifest_name)
        manifest = parse_json(raw_manifest, "Candidate manifest")
        require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == 1, "Unsupported manifest schema")
        require(manifest.get("version") == version and manifest.get("tag") == tag, "Candidate version/tag mismatch")
        require(manifest.get("source_commit") == commit, "Candidate source commit mismatch")
        require(manifest.get("target") == target, "Candidate target mismatch")
        contracts = manifest.get("contracts")
        require(isinstance(contracts, dict) and set(contracts) == set(DESKTOP_CONTRACTS), "Candidate contracts mismatch")
        require(all(type(contracts[key]) is type(value) and contracts[key] == value for key, value in DESKTOP_CONTRACTS.items()), "Candidate contracts mismatch")
        build = manifest.get("build")
        require(isinstance(build, dict), "Candidate build metadata is missing")
        require(build.get("goos") == goos and build.get("goarch") == goarch, "Candidate build target mismatch")
        require(isinstance(build.get("go_version"), str) and build["go_version"].startswith("go"), "Candidate toolchain metadata is missing")
        require(target not in GO_FLOOR or build["go_version"] == GO_FLOOR[target], "Candidate was not built with the target's floor Go toolchain")
        require(type(build.get("cgo_enabled")) is str and build["cgo_enabled"] in ("0", "1"), "Candidate CGO metadata is invalid")
        archive = read_file(directory / archive_name)
        check_blob(manifest.get("archive"), archive, archive_name, "Archive")
        validate_archive(archive, manifest)
        manifests.append(manifest)
        files.extend(((archive_name, archive), (manifest_name, raw_manifest)))
    for target, spec in mobile.PLATFORMS.items():
        directory = root / "dist" / target
        raw_manifest = read_file(directory / spec["manifest"])
        archive = read_file(directory / spec["archive"])
        manifest = parse_json(raw_manifest, "Mobile candidate manifest")
        try:
            # Re-derives slice identity, 16 KiB alignment, the header ABI, the declared minimum OS and every file hash.
            mobile.validate(manifest, archive, target, version, tag, commit, abi, mobile.MINIMUM[target])
        except mobile.MobileError as error:
            raise PublishError("Mobile candidate " + target + ": " + str(error)) from None
        manifests.append(manifest)
        files.extend(((spec["archive"], archive), (spec["manifest"], raw_manifest)))
    combined = {"schema_version": 1, "version": version, "tag": tag, "source_commit": commit,
                "contracts": release_contracts(abi), "artifacts": manifests}
    files.append(("manifest.json", json_bytes(combined)))
    return files


REPOSITORY = "MelonSmasher/noli-mesh-core"
DOWNLOAD = "https://github.com/" + REPOSITORY + "/releases/download/"


class GitHub:
    """Public release downloads follow GitHub's asset redirects without credentials."""
    def __init__(self, tag):
        self.base = DOWNLOAD + tag + "/"

    def request(self, method, path):
        require(method == "GET", "Release downloads are read-only")
        try:
            return urllib.request.urlopen(self.base + path, timeout=300)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                error.close()
                return None
            error.close()
            raise PublishError("GitHub asset download failed") from None

    def get_json(self, path):
        response = self.request("GET", path)
        require(response is not None, "Release manifest is missing")
        with response:
            data = response.read(JSON_LIMIT + 1)
        require(len(data) <= JSON_LIMIT, "Release metadata exceeds limit")
        return parse_json(data, "Release manifest")


def gh(*args):
    result = subprocess.run(["gh", *args, "--repo", REPOSITORY], capture_output=True)
    require(result.returncode == 0, "GitHub release operation failed; details withheld")
    return result.stdout


def dry_run():
    # Branch pipelines build only the mobile packages; desktop builds are tag-only.
    require(not os.environ.get("GITHUB_REF_TYPE") == "tag", "A tag pipeline publishes; it never dry-runs")
    commit = os.environ.get("GITHUB_SHA", "")
    require(SHA_PATTERN.fullmatch(commit), "Dry run requires the full lowercase source commit SHA")
    files = load_candidates(Path(__file__).resolve().parents[2], None, commit, DRY_RUN_VERSION, desktop=False)
    require(files[-1][0] == "manifest.json", "The completion manifest must be uploaded last")
    for name, data in files:
        print("would publish release asset " + DRY_RUN_VERSION + "/" + name + "  sha256 "
              + hashlib.sha256(data).hexdigest() + "  " + str(len(data)) + " bytes")
    print("Dry run: every mobile candidate passed the publisher's checks; nothing was uploaded")


def main():
    if sys.argv[1:] == ["--dry-run"]:
        return dry_run()
    require(len(sys.argv) == 1, "Publisher accepts no arguments or manual publication mode")
    require(os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF_TYPE") == "tag", "Publication requires a tagged push")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "Unexpected release repository")
    tag = os.environ.get("GITHUB_REF_NAME", "")
    commit = os.environ.get("GITHUB_SHA", "")
    require(TAG_PATTERN.fullmatch(tag) and SHA_PATTERN.fullmatch(commit), "Invalid release identity")
    require(os.environ.get("GITHUB_TOKEN"), "GITHUB_TOKEN is required")
    files = load_candidates(Path(__file__).resolve().parents[2], tag, commit)
    # A draft keeps partial uploads out of the public download namespace.
    probe = subprocess.run(["gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "isDraft,assets"], capture_output=True)
    existing = set()
    if probe.returncode == 0:
        release = parse_json(probe.stdout, "Existing release")
        assets = release.get("assets")
        require(isinstance(assets, list), "Existing release assets are invalid")
        names = [asset.get("name") for asset in assets if isinstance(asset, dict)]
        existing = set(names)
        require(len(names) == len(assets) and len(existing) == len(names), "Existing release asset names are invalid")
        require(existing <= {name for name, _ in files}, "Existing release has unexpected assets")
        if not release.get("isDraft"):
            require(existing == {name for name, _ in files}, "Published release is incomplete")
    else:
        args = ["release", "create", tag, "--draft", "--verify-tag", "--target", commit, "--title", tag, "--notes", RELEASE_DESCRIPTION]
        if "-" in tag.split("+", 1)[0]:
            args.append("--prerelease")
        gh(*args)
    with tempfile.TemporaryDirectory() as directory:
        paths = []
        for name, data in files:
            path = Path(directory) / name
            path.write_bytes(data)
            paths.append(str(path))
        downloaded = Path(directory) / "verified"
        downloaded.mkdir()
        if existing:
            gh("release", "download", tag, "--dir", str(downloaded))
            for name, data in files:
                if name in existing:
                    require((downloaded / name).read_bytes() == data, "Immutable release asset conflict: " + name)
        missing = [path for path in paths if Path(path).name not in existing]
        if missing:
            gh("release", "upload", tag, *missing)
        gh("release", "download", tag, "--dir", str(downloaded), "--clobber")
        for name, data in files:
            require((downloaded / name).read_bytes() == data, "Uploaded asset differs: " + name)
    gh("release", "edit", tag, "--draft=false")
    print("Published and verified " + tag)


if __name__ == "__main__":
    try:
        main()
    except PublishError as error:
        print("Publication failed: " + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Never emit traceback/HTTP response details: they may contain credentials.
        print("Publication failed: unexpected error (details withheld)", file=sys.stderr)
        sys.exit(1)
