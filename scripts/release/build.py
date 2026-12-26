#!/usr/bin/env python3
"""Build native, tagged helper archives; Python standard library only."""

import base64
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import struct
import subprocess
import sys
import tarfile
import tempfile

import mobile

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {"darwin-arm64": ("darwin", "arm64"), "darwin-amd64": ("darwin", "amd64"), "linux-amd64": ("linux", "amd64"),
           "linux-arm64": ("linux", "arm64"), "windows-amd64": ("windows", "amd64"),
           "windows-arm64": ("windows", "arm64")}
# Targets built on another host, as (GOHOSTOS, GOHOSTARCH). The Windows helpers are
# pure Go (cgo off), so they cross-compile with the release Go 1.27 image on Linux.
# The build can't run them; it checks the embedded version and the PE header
# instead, and the registry smoke runs each published helper on its own Windows runner.
CROSS_HOSTS = {"windows-amd64": ("linux", "amd64"), "windows-arm64": ("linux", "amd64")}
# Minimum macOS of each darwin helper: the oldest release its Go toolchain supports.
# cgo links with clang, whose default is the build host's own macOS,
# so the build sets MACOSX_DEPLOYMENT_TARGET and the build,
# publisher and smoke all re-read LC_BUILD_VERSION. Go 1.27 requires macOS 13
# (go.dev/doc/go1.27#darwin). Intel Macs such as the 2015 MacBook Pro stop at
# macOS 12, and Go 1.26 is the last release line that supports it, so
# darwin-amd64 builds with exactly GO_FLOOR's toolchain. Go 1.26 receives security
# fixes until Go 1.28 ships (February 2027); raising this minimum then is a
# deliberate release decision.
MACOS_MINIMUM = {"darwin-arm64": "13.0", "darwin-amd64": "12.0"}
GO_FLOOR = {"darwin-amd64": "go1.26.9"}
FLOOR_MODFILE = "build/go-floor/go.mod"
MACHO_CPU = {"arm64": 0x0100000C, "amd64": 0x01000007}
MACHO_EXECUTE = 2
PLATFORM_MACOS = 1
# Minimum Windows of each Windows helper: Go 1.21 and later require Windows 10 or
# Windows Server 2016 (go.dev/wiki/MinimumRequirements), the helper calls no newer
# API without a fallback, and Go 1.27 writes 10.0 as the PE subsystem version the
# loader enforces. The build, publisher and smoke re-read it from the header, and
# the release smoke runs on GitHub-hosted Windows Server 2022 (amd64) and
# Windows 11 (arm64).
WINDOWS_MINIMUM = {"windows-amd64": "10.0", "windows-arm64": "10.0"}
PE_MACHINE = {"amd64": 0x8664, "arm64": 0xAA64}
TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z')
NOTICE = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors)([._-].*)?$", re.I)
# desktop_ipc 4 and state 2 (0.2.0): the status_wait and set_role ops, dial's
# forwarded field (rc.8) and the control_no_ssh controller role, which an older
# core cannot read from state.
CONTRACTS = {"desktop_ipc": 4, "mesh_wire": 1, "state": 2, "mobile_c_abi": None}


class ReleaseError(Exception):
    pass


def run(args, env=None):
    # Captured diagnostics may contain private module URLs or credentials. Never
    # surface them, nor arbitrary environment or command argument values.
    try:
        result = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False, env=env)
    except OSError:
        raise ReleaseError("Required release command is unavailable") from None
    if result.returncode:
        raise ReleaseError("Release command failed: " + Path(args[0]).name)
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ReleaseError("Release command returned invalid UTF-8") from None


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def inventory(name, data):
    return {"filename": name, "sha256": sha256(data), "size": len(data)}


def objects(text):
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        value, position = decoder.raw_decode(text, position)
        yield value


def public(value):
    # Published evidence must not leak runner paths, URL userinfo or credentials.
    # Reject rather than silently alter evidence. Ordinary Go module paths and
    # compiler switches such as -O2 are not local filesystem paths.
    if re.search(r"(?:^|[\s=,\"'])/(?:[^\s]*)|(?:-I|-L|-isystem)/|[A-Za-z]:[\\/]|://[^/\s]*@", value):
        raise ReleaseError("Build evidence contains a local path or URL credentials")
    if any(secret and secret in value for name, secret in os.environ.items()
           if name.endswith(("TOKEN", "PASSWORD", "SECRET", "API_KEY"))):
        raise ReleaseError("Build evidence contains a credential")
    return value


def binary_info(executable, env=None):
    lines = run(["go", "version", "-m", str(executable)], env=env).splitlines()
    if not lines or ": " not in lines[0]:
        raise ReleaseError("Missing binary Go toolchain evidence")
    return (lines[0].rsplit(": ", 1)[1],) + module_info(lines[1:])


def module_info(lines):
    # `go version -m` lines, or the module information embedded in a library.
    modules = []
    settings = {}
    module_path = None
    for line in lines:
        parts = line.strip().split("\t")
        if parts[0] == "path" and len(parts) == 2:
            module_path = parts[1]
        elif parts[0] in ("mod", "dep") and len(parts) >= 3:
            modules.append({"kind": parts[0], "path": parts[1], "version": parts[2],
                            "sum": parts[3] if len(parts) > 3 else ""})
        elif parts[0] == "=>" and len(parts) >= 3 and modules:
            modules[-1]["replacement"] = {"path": parts[1], "version": parts[2],
                                          "sum": parts[3] if len(parts) > 3 else ""}
        elif parts[0] == "build" and len(parts) == 2 and "=" in parts[1]:
            key, value = parts[1].split("=", 1)
            settings[key] = value
    if not module_path or not any(m["kind"] == "mod" for m in modules):
        raise ReleaseError("Missing binary module evidence")
    return modules, settings


def module_notices(packages, linked, product="Noli mesh helper"):
    by_module = {}
    for package in packages:
        if package.get("Error") or package.get("DepsErrors") or package.get("Incomplete"):
            raise ReleaseError("Incomplete native dependency graph")
        module = package.get("Module")
        if not module or module.get("Main"):
            continue
        effective = module.get("Replace", module)
        root = Path(effective.get("Dir", "")).resolve()
        directory = Path(package.get("Dir", "")).resolve()
        if not effective.get("Dir") or not package.get("Dir") or not directory.is_relative_to(root):
            raise ReleaseError("Invalid native dependency directory")
        entry = by_module.setdefault(module["Path"], {
            "module": module, "root": root, "directories": set()})
        if entry["module"] != module:
            raise ReleaseError("Conflicting native dependency metadata")
        while True:
            entry["directories"].add(directory)
            if directory == root:
                break
            directory = directory.parent
    files = {}
    module_files = {}
    summary = [product + ": linked Go module dependency inventory", ""]
    for dependency in sorted(linked, key=lambda m: m["path"]):
        name = dependency["path"]
        public(name)
        entry = by_module.get(name)
        if entry is None:
            raise ReleaseError("Binary dependency is absent from native package graph")
        effective = dependency.get("replacement", dependency)
        metadata = entry["module"].get("Replace", entry["module"])
        if not effective["version"] or effective["version"] == "(devel)":
            raise ReleaseError("Unversioned or local module replacement cannot be released")
        if (entry["module"].get("Version") != dependency["version"] or
                metadata.get("Path") != effective["path"] or
                metadata.get("Version") != effective["version"]):
            raise ReleaseError("Binary dependency differs from native package graph")
        public(effective["path"])
        public(effective["version"])
        checksum = effective["sum"]
        try:
            valid_sum = checksum.startswith("h1:") and len(base64.b64decode(checksum[3:], validate=True)) == 32
        except ValueError:
            valid_sum = False
        if not valid_sum:
            raise ReleaseError("Linked Go dependency is missing its authenticated module checksum")
        prefix = "notices/" + name.replace("/", "__") + "@" + dependency["version"]
        paths = []
        for directory in sorted(entry["directories"]):
            for source in sorted(directory.iterdir()):
                if not NOTICE.fullmatch(source.name) or not source.is_file():
                    continue
                # Never follow a notice symlink outside the authenticated module.
                if not source.resolve().is_relative_to(entry["root"]):
                    raise ReleaseError("Dependency notice escapes module root")
                path = prefix + "/" + source.relative_to(entry["root"]).as_posix()
                data = source.read_bytes()
                if not data.strip():
                    raise ReleaseError("Dependency notice is empty")
                data.decode("utf-8")
                if path in files and files[path] != data:
                    raise ReleaseError("Dependency notice filename collision")
                files[path] = data
                paths.append(path)
        if not paths:
            raise ReleaseError("Linked Go dependency has no license notice")
        module_files[name] = sorted(set(paths))
        summary.append(name + "\t" + dependency["version"] + "\t" + str(len(paths)) + " notice file(s)")
    files["notices/MODULES.txt"] = ("\n".join(summary) + "\n").encode("utf-8")
    return files, module_files


def spdx(version, commit, target, created, toolchain, modules, files, module_files, build):
    document_id = "SPDXRef-DOCUMENT"
    helper_id = "SPDXRef-noli-mesh"
    tool_id = "SPDXRef-Go-Toolchain"
    file_ids = {name: "SPDXRef-File-" + sha256(name.encode()) for name in files}
    extracted = {}
    file_entries = []
    for name, data in sorted(files.items()):
        license_ids = ["NOASSERTION"]
        if name == "LICENSE" or (name.startswith("notices/") and name != "notices/MODULES.txt"):
            identifier = "LicenseRef-" + sha256(data)
            extracted[identifier] = {"licenseId": identifier, "extractedText": data.decode("utf-8"),
                                     "name": "Distributed notice text (unclassified)"}
            license_ids = [identifier]
        file_entries.append({"SPDXID": file_ids[name], "fileName": "./" + name,
                             "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(data)},
                                           {"algorithm": "SHA1", "checksumValue": hashlib.sha1(data).hexdigest()}],
                             "licenseConcluded": "NOASSERTION", "licenseInfoInFiles": license_ids,
                             "copyrightText": "NOASSERTION"})
    def package(identifier, name, package_version):
        return {"SPDXID": identifier, "name": name, "versionInfo": package_version,
                "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION"}
    helper = package(helper_id, "noli-mesh", version)
    # Mobile packages share this SBOM writer; their targets have no helper executable.
    executable = executable_name(target) if target in TARGETS else None
    if executable in files:
        helper["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha256(files[executable])}]
    helper["sourceInfo"] = "Source commit " + commit + "; native target " + target
    helper["comment"] = "Native binary build evidence: " + json.dumps(build, sort_keys=True)
    packages = [helper, package(tool_id, "Go toolchain", toolchain)]
    relationships = [{"spdxElementId": document_id, "relationshipType": "DESCRIBES", "relatedSpdxElement": helper_id},
                     {"spdxElementId": tool_id, "relationshipType": "BUILD_TOOL_OF", "relatedSpdxElement": helper_id}]
    for name in sorted(files):
        relationships.append({"spdxElementId": helper_id, "relationshipType": "CONTAINS",
                              "relatedSpdxElement": file_ids[name]})
    relationships.append({"spdxElementId": tool_id, "relationshipType": "CONTAINS",
                          "relatedSpdxElement": file_ids["notices/GO-LICENSE"]})
    for module in sorted(modules, key=lambda m: m["path"]):
        identifier = "SPDXRef-Module-" + sha256(module["path"].encode())
        effective = module.get("replacement", module)
        entry = package(identifier, module["path"], module["version"])
        entry["sourceInfo"] = "Go module " + effective["path"] + "@" + effective["version"]
        entry["externalRefs"] = [{"referenceCategory": "OTHER",
                                  "referenceType": "https://go.dev/ref/mod#authenticating-modules",
                                  "referenceLocator": effective["sum"]}]
        entry["comment"] = ("Go h1 is SHA-256 over the normalized module file tree, not a checksum of a downloaded archive. "
                            "License identifiers are not inferred; actual notice texts are included as extracted licensing information.")
        packages.append(entry)
        relationships.append({"spdxElementId": helper_id, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": identifier})
        for name in module_files[module["path"]]:
            relationships.append({"spdxElementId": identifier, "relationshipType": "CONTAINS", "relatedSpdxElement": file_ids[name]})
    digest = sha256(json_bytes({"build": build, "files": [inventory(n, d) for n, d in sorted(files.items())]}))
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": document_id,
            "name": "noli-mesh-" + version + "-" + target,
            "documentNamespace": "https://spdx.org/spdxdocs/noli-mesh-" + commit + "-" + target + "-" + digest,
            "creationInfo": {"creators": ["Tool: noli-mesh-release-build.py"], "created": created},
            "packages": packages, "files": file_entries, "relationships": relationships,
            "hasExtractedLicensingInfos": [extracted[key] for key in sorted(extracted)]}


def archive_bytes(files):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name in EXECUTABLE_NAMES else 0o644
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def release_identity():
    """(tag, commit, created) of the checked-out tagged CI release source."""
    tag = (os.environ.get("GITHUB_REF_NAME", "") if os.environ.get("GITHUB_REF_TYPE") == "tag" else "")
    commit = os.environ.get("GITHUB_SHA", "")
    if not TAG.fullmatch(tag) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ReleaseError("A supported CI release tag and full source commit are required")
    if run(["git", "rev-parse", "HEAD"]).strip() != commit:
        raise ReleaseError("CI source commit differs from checked-out source")
    if run(["git", "rev-parse", "refs/tags/" + tag + "^{commit}"]).strip() != commit:
        raise ReleaseError("Release tag differs from checked-out source")
    return tag, commit, commit_time(commit)


def commit_time(commit):
    return datetime.datetime.fromtimestamp(int(run(["git", "show", "-s", "--format=%ct", commit]).strip()),
                                           datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def license_files(goroot):
    """The source LICENSE and the Go toolchain's LICENSE (runtime and standard library)."""
    files = {}
    license_file = ROOT / "LICENSE"
    if not license_file.is_file():
        raise ReleaseError("Source LICENSE is required")
    files["LICENSE"] = license_file.read_bytes()
    if not files["LICENSE"].strip():
        raise ReleaseError("Source LICENSE is empty")
    goroot = Path(goroot)
    go_license = goroot / "LICENSE"
    if not go_license.exists() and goroot.name == "libexec":
        go_license = goroot.parent / "LICENSE"
    if not go_license.is_file():
        raise ReleaseError("Go toolchain LICENSE is required")
    files["notices/GO-LICENSE"] = go_license.read_bytes()
    if not files["notices/GO-LICENSE"].strip():
        raise ReleaseError("Go toolchain LICENSE is empty")
    return files


def write_outputs(destination, outputs):
    destination.mkdir(parents=True, exist_ok=True)
    # Stage complete bytes before replacing outputs, avoiding partial files.
    for name, data in outputs:
        with tempfile.NamedTemporaryFile(dir=destination, delete=False) as staged:
            staged_path = Path(staged.name)
            try:
                staged.write(data)
                staged.flush()
                os.fsync(staged.fileno())
            except BaseException:
                staged_path.unlink(missing_ok=True)
                raise
        try:
            staged_path.chmod(0o644)
            staged_path.replace(destination / name)
        finally:
            staged_path.unlink(missing_ok=True)


def floor_modfile(target):
    """Writes FLOOR_MODFILE for a GO_FLOOR target and returns its absolute path.
    It is go.mod with only the go directive lowered to the floor toolchain, plus
    go.sum unchanged: the same requirements and checksums, so the toolchain that
    predates go.mod's directive builds the identical dependency graph."""
    language = GO_FLOOR[target][2:]
    lowered, count = re.subn(r"^go [0-9]+\.[0-9]+(?:\.[0-9]+)?$", "go " + language,
                             (ROOT / "go.mod").read_text(encoding="utf-8"), flags=re.M)
    if count != 1:
        raise ReleaseError("go.mod must declare exactly one go directive")
    path = ROOT / FLOOR_MODFILE
    path.parent.mkdir(parents=True, exist_ok=True)
    write_outputs(path.parent, [("go.mod", lowered.encode("utf-8")), ("go.sum", (ROOT / "go.sum").read_bytes())])
    return path


def macos_executable_minimum(data, goarch):
    """LC_BUILD_VERSION's minimum macOS ("major.minor") of a 64-bit macOS
    executable for goarch, or None for any other bytes."""
    if len(data) < 32 or struct.unpack_from("<I", data)[0] != 0xFEEDFACF or struct.unpack_from("<I", data, 12)[0] != MACHO_EXECUTE:
        return None
    try:
        cputype, build_platform, minimum = mobile.macho_build(data)
    except (mobile.MobileError, struct.error):
        return None
    return minimum if cputype == MACHO_CPU[goarch] and build_platform == PLATFORM_MACOS else None


def executable_name(target):
    """The helper's file name in the archive: Windows runs only .exe files."""
    return "noli-mesh.exe" if TARGETS[target][0] == "windows" else "noli-mesh"


EXECUTABLE_NAMES = ("noli-mesh", "noli-mesh.exe")


def windows_executable_minimum(data, goarch):
    """The PE subsystem version ("major.minor"), the oldest Windows the loader
    runs it on, of a 64-bit (PE32+) console executable (not a DLL) for goarch, or
    None for any other bytes. The operating system version must agree."""
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    header = struct.unpack_from("<I", data, 0x3C)[0]
    # PE signature, COFF header (20 bytes), then the optional header through Subsystem.
    if header + 24 + 70 > len(data) or data[header:header + 4] != b"PE\0\0":
        return None
    machine = struct.unpack_from("<H", data, header + 4)[0]
    characteristics = struct.unpack_from("<H", data, header + 22)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    system = struct.unpack_from("<HH", data, optional + 40)
    subsystem_version = struct.unpack_from("<HH", data, optional + 48)
    subsystem = struct.unpack_from("<H", data, optional + 68)[0]
    if (machine != PE_MACHINE.get(goarch) or magic != 0x20B or subsystem != 3 or characteristics & 0x0002 == 0
            or characteristics & 0x2000 != 0 or system != subsystem_version):
        return None
    return "%d.%d" % subsystem_version


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "modfile" and sys.argv[2] in GO_FLOOR:
        # Verification jobs pass it as GOFLAGS=-modfile=<absolute path>, which
        # test subprocesses running go from other directories inherit.
        print(floor_modfile(sys.argv[2]))
        return
    if len(sys.argv) != 2 or sys.argv[1] not in TARGETS:
        raise ReleaseError("Usage: build.py {" + "|".join(TARGETS) + "} | build.py modfile {" + "|".join(GO_FLOOR) + "}")
    target = sys.argv[1]
    goos, goarch = TARGETS[target]
    host = CROSS_HOSTS.get(target, (goos, goarch))
    tag, commit, created = release_identity()
    machine = {"aarch64": "arm64", "arm64": "arm64", "amd64": "amd64", "x86_64": "amd64"}.get(platform.machine().lower())
    if (platform.system().lower(), machine) != host:
        raise ReleaseError("Release target must build on its release runner")
    go_environment = dict(os.environ)
    if target in CROSS_HOSTS:
        # Pure Go: no host C toolchain may reach the cross-compiled helper.
        go_environment.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
    if target in MACOS_MINIMUM:
        go_environment["MACOSX_DEPLOYMENT_TARGET"] = MACOS_MINIMUM[target]
    module_flags = ["-mod=readonly"]
    if target in GO_FLOOR:
        go_environment["GOTOOLCHAIN"] = "local"
        floor_modfile(target)
        module_flags.append("-modfile=" + FLOOR_MODFILE)
    keys = ["GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH", "GOVERSION", "GOROOT", "CGO_ENABLED", "CC",
            "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS", "GOFLAGS", "GOEXPERIMENT", "GOAMD64", "GOARM64"]
    environment = json.loads(run(["go", "env", "-json"] + keys, env=go_environment))
    if any(environment[key] != expected for key, expected in
           [("GOOS", goos), ("GOARCH", goarch), ("GOHOSTOS", host[0]), ("GOHOSTARCH", host[1])]):
        raise ReleaseError("Go target and host must match the release target and runner")
    if target in CROSS_HOSTS and environment["CGO_ENABLED"] != "0":
        raise ReleaseError("Cross-compiled helpers must build without cgo")
    if target in GO_FLOOR and environment["GOVERSION"] != GO_FLOOR[target]:
        raise ReleaseError("Target requires exactly the " + GO_FLOOR[target] + " toolchain")
    if environment["CGO_ENABLED"] not in ("0", "1"):
        raise ReleaseError("Invalid cgo build setting")
    version = tag[1:]
    flags = module_flags + ["-trimpath", "-buildvcs=false", "-ldflags", "-X main.version=" + version]
    with tempfile.TemporaryDirectory(prefix="noli-mesh-release-") as temporary:
        executable = Path(temporary) / executable_name(target)
        run(["go", "build"] + flags + ["-o", str(executable), "./cmd/noli-mesh"], env=go_environment)
        if target in CROSS_HOSTS:
            # It can't run here; -trimpath keeps -ldflags out of the build info, so
            # require the stamped version in the bytes. The registry smoke runs it.
            if version.encode() not in executable.read_bytes():
                raise ReleaseError("Built helper lacks its release version")
        else:
            reported = run([str(executable), "--version"]).strip()
            if reported != "noli-mesh " + version:
                raise ReleaseError("Built helper reports an incorrect release version")
        toolchain, binary_modules, settings = binary_info(executable, go_environment)
        if toolchain != environment["GOVERSION"]:
            raise ReleaseError("Binary toolchain differs from selected Go toolchain")
        if any(settings.get(key) != value for key, value in
               [("GOOS", goos), ("GOARCH", goarch), ("CGO_ENABLED", environment["CGO_ENABLED"]), ("-trimpath", "true")]):
            raise ReleaseError("Binary build settings differ from requested release build")
        packages = list(objects(run(["go", "list"] + module_flags + ["-deps", "-json", "./cmd/noli-mesh"], env=go_environment)))
        main_modules = [m for m in binary_modules if m["kind"] == "mod"]
        main_paths = {p["Module"]["Path"] for p in packages if p.get("Module", {}).get("Main")}
        if len(main_modules) != 1 or main_paths != {main_modules[0]["path"]}:
            raise ReleaseError("Binary source module differs from native dependency graph")
        dependencies = [m for m in binary_modules if m["kind"] == "dep"]
        files, module_files = module_notices(packages, dependencies)
        files.update(license_files(environment["GOROOT"]))
        files[executable.name] = executable.read_bytes()
        if target in MACOS_MINIMUM and macos_executable_minimum(files[executable.name], goarch) != MACOS_MINIMUM[target]:
            raise ReleaseError("Built helper's minimum macOS differs from " + MACOS_MINIMUM[target])
        if target in WINDOWS_MINIMUM and windows_executable_minimum(files[executable.name], goarch) != WINDOWS_MINIMUM[target]:
            raise ReleaseError("Built helper's minimum Windows differs from " + WINDOWS_MINIMUM[target])
        build = {"go_version": toolchain, "goos": goos, "goarch": goarch,
                 "cgo_enabled": environment["CGO_ENABLED"], "command_flags": flags,
                 "binary_settings": {key: public(value) for key, value in sorted(settings.items())},
                 "go_flags": public(environment["GOFLAGS"]), "go_experiment": public(environment["GOEXPERIMENT"]),
                 "cgo_flags": {key.lower(): public(environment[key]) for key in
                               ["CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS"]}}
        if environment["CGO_ENABLED"] == "1":
            compiler = shlex.split(environment["CC"])
            if not compiler:
                raise ReleaseError("Missing native C compiler")
            build["c_compiler"] = Path(compiler[0]).name
            build["c_compiler_version"] = public(run(compiler + ["--version"]).splitlines()[0])
        files["sbom.spdx.json"] = json_bytes(spdx(version, commit, target, created, toolchain,
                                                  dependencies, files, module_files, build))
        archive_name = "noli-mesh-" + target + ".tar.gz"
        compressed = archive_bytes(files)
        manifest = {"schema_version": 1, "version": version, "tag": tag, "source_commit": commit,
                    "target": target, "contracts": CONTRACTS, "build": build,
                    "archive": inventory(archive_name, compressed),
                    "executable": inventory(executable.name, files[executable.name]),
                    "sbom": {"filename": "sbom.spdx.json", "sha256": sha256(files["sbom.spdx.json"])},
                    "notices": [inventory(name, data) for name, data in sorted(files.items()) if name.startswith("notices/")]}
        if target in MACOS_MINIMUM:
            manifest["minimum"] = MACOS_MINIMUM[target]
        if target in WINDOWS_MINIMUM:
            manifest["minimum"] = WINDOWS_MINIMUM[target]
        write_outputs(ROOT / "dist" / target,
                      [(archive_name, compressed), ("manifest-" + target + ".json", json_bytes(manifest))])
    print("Built release artifacts for " + target)


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as error:
        print("Release artifact build failed: " + str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        # Suppress arbitrary paths, subprocess output and exception payloads.
        print("Release artifact build failed; invalid or unavailable build inputs.", file=sys.stderr)
        sys.exit(1)
