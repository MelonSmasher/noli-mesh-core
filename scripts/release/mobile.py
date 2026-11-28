#!/usr/bin/env python3
"""Mobile release artifacts: the iOS XCFramework and Android AAR packages and
the checks the builder, the publisher and the reference consumer share.

Python standard library only. Nothing here needs Xcode or the NDK, so the
publisher re-checks 16 KiB alignment and slice identity from the bytes it is
about to upload, and a consumer can do the same from the bytes it downloaded.

Command line (used by scripts/mobile/check-16k-controls.sh):
  mobile.py aar OUT.aar MIN_SDK ABI=LIB.so... [--phase N]
"""

import hashlib
import io
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib

PAGE = 16384
SCHEMA_VERSION = 1
# Untagged branch builds; publish.py refuses them because they carry no tag.
DRY_RUN_VERSION = "0.0.0-dry-run"
HEADER = "noli_mesh.h"
XCFRAMEWORK = "NoliMesh.xcframework"
AAR = "noli-mesh.aar"
AAR_NAMESPACE = "codes.noli.mesh"
PLATFORMS = {
    "ios": {"archive": "noli-mesh-ios.tar.gz", "manifest": "manifest-ios.json", "package": XCFRAMEWORK,
            "format": "xcframework", "targets": ("ios-arm64", "ios-arm64-simulator")},
    "android": {"archive": "noli-mesh-android.tar.gz", "manifest": "manifest-android.json", "package": AAR,
                "format": "aar", "targets": ("android-arm64-v8a", "android-x86_64")},
}
# Mach-O LC_BUILD_VERSION platform: 2 iOS device, 7 iOS simulator.
IOS_SLICES = {"ios-arm64": (2, None), "ios-arm64-simulator": (7, "simulator")}
# ELF e_machine: 183 AArch64, 62 x86-64.
ANDROID_SLICES = {"android-arm64-v8a": ("arm64-v8a", 183), "android-x86_64": ("x86_64", 62)}
MACHO_ARM64 = 0x0100000C
LC_BUILD_VERSION = 0x32
IOS_FRAMEWORKS = ["CoreFoundation", "Security"]
IOS_LIBRARIES = ["resolv"]
SINGLE_GO_RUNTIME = ("Link exactly one Go runtime per app process: no libtailscale, TailscaleKit, gomobile "
                     "or other Go c-archive/c-shared library may be linked next to this library.")
PIN_TEST = "TestPinnedTailscaleNetworkHooks"
GATES = {"ios": ("symbols", "link"), "android": ("symbols", "page_size_16k", "zipalign_p16")}
TOOLCHAIN = {"ios": ("go_version", "xcode_version", "xcode_build", "iphoneos_sdk", "iphonesimulator_sdk", "clang_version"),
             "android": ("go_version", "ndk_revision", "ndk_release", "clang_version", "build_tools")}
# The one declaration of each platform's minimum OS: the build scripts read it
# (`mobile.py minimum PLATFORM`), libraries are compiled and checked for it, and
# manifests publish it as `minimum`. Apps must target at least this; older OS
# versions are not qualified. Changing it is a deliberate release decision.
MINIMUM = {"ios": "17.0", "android": 26}
IOS_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
MODINFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
MODINFO_END = bytes.fromhex("f932433186182072008242104116d8f2")
UNPACKED_LIMIT = 1024 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")


class MobileError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise MobileError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def record(name, data):
    return {"filename": name, "sha256": sha256(data), "size": len(data)}


def check_record(value, data, name, label):
    require(isinstance(value, dict) and value.get("filename") == name, label + " metadata is missing or misnamed")
    require(isinstance(value.get("sha256"), str) and DIGEST.fullmatch(value["sha256"]), label + " has an invalid SHA-256")
    require(type(value.get("size")) is int and value["size"] == len(data), label + " size mismatch")
    require(sha256(data) == value["sha256"], label + " SHA-256 mismatch")


def parse_json(data, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, label + " contains duplicate JSON keys")
            result[key] = value
        return result
    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError):
        raise MobileError(label + " is not valid JSON") from None
    require(isinstance(value, dict), label + " must be a JSON object")
    return value


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def header_abi(data):
    found = re.findall(rb"^#define NOLI_MESH_ABI_VERSION ([1-9][0-9]*)u$", data, re.M)
    require(len(found) == 1, "Header does not declare exactly one NOLI_MESH_ABI_VERSION")
    return int(found[0])


def header_functions(data):
    names = sorted(set(re.findall(rb"^(?:void|u?int32_t) +(noli_mesh_[a-z_]+)\(", data, re.M)))
    require(len(names) >= 18, "Header declares too few noli_mesh_* functions")
    return [name.decode() for name in names]


def go_modinfo(data):
    """Go's embedded module information (as `go version -m` prints it).
    `go version -m` cannot read a c-archive, so read the linked bytes."""
    start = 0
    while True:
        start = data.find(MODINFO_START, start)
        require(start >= 0, "Library lacks Go module build information")
        end = data.find(MODINFO_END, start, start + 1024 * 1024)
        text = data[start + len(MODINFO_START):end] if end >= 0 else b""
        if text.startswith(b"path\t"):
            return text.decode("utf-8")
        start += 1


# --- Android -----------------------------------------------------------------

def elf_load(data):
    """(e_machine, [(p_offset, p_vaddr, p_align)] of PT_LOAD) of an ELF64 shared object."""
    require(len(data) >= 64 and data[:4] == b"\x7fELF", "Library is not an ELF file")
    require(data[4] == 2 and data[5] == 1, "Library is not a 64-bit little-endian ELF file")
    e_type, machine = struct.unpack_from("<HH", data, 16)
    require(e_type == 3, "Library is not an ELF shared object")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    require(phentsize == 56 and phnum > 0 and phoff + phnum * 56 <= len(data), "ELF program headers are invalid")
    loads = []
    for index in range(phnum):
        base = phoff + index * 56
        if struct.unpack_from("<I", data, base)[0] == 1:
            offset, vaddr = struct.unpack_from("<QQ", data, base + 8)
            loads.append((offset, vaddr, struct.unpack_from("<Q", data, base + 48)[0]))
    require(loads, "ELF library has no LOAD segments")
    return machine, loads


def check_android_library(data, target):
    abi, machine = ANDROID_SLICES[target]
    actual, loads = elf_load(data)
    require(actual == machine, "Android library architecture does not match " + target)
    for offset, vaddr, align in loads:
        require(align >= PAGE and align & (align - 1) == 0, "Android library " + abi + " has a LOAD segment aligned below 16 KiB")
        require((vaddr - offset) % PAGE == 0, "Android library " + abi + " LOAD segment is not 16 KiB congruent")


def aar_manifest(min_sdk):
    return ('<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="' + AAR_NAMESPACE + '">\n'
            '    <uses-sdk android:minSdkVersion="' + str(min_sdk) + '" />\n'
            '</manifest>\n').encode()


def build_aar(libraries, min_sdk, phase=0):
    """A deterministic AAR with jni/<abi>/libnolimesh.so stored uncompressed at
    16 KiB-aligned offsets (Android's 0xD935 alignment extra field), so
    `zipalign -c -P 16 4` accepts it. `phase` misaligns on purpose (controls)."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        def add(name, data, stored=False):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
            if stored:
                start = out.tell() + 30 + len(name.encode())
                pad = (phase - (start + 6)) % PAGE + 6
                info.extra = struct.pack("<HHH", 0xD935, pad - 4, PAGE) + bytes(pad - 6)
            archive.writestr(info, data)
        add("AndroidManifest.xml", aar_manifest(min_sdk))
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as classes:
            entry = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=(1980, 1, 1, 0, 0, 0))
            classes.writestr(entry, b"Manifest-Version: 1.0\r\n\r\n")
        add("classes.jar", jar.getvalue())
        add("R.txt", b"")
        for abi in sorted(libraries):
            add("jni/" + abi + "/libnolimesh.so", libraries[abi], stored=True)
    return out.getvalue()


def read_aar(data, targets, min_sdk):
    """Validates an AAR's structure and returns {target: library bytes}."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            expected = {"AndroidManifest.xml", "classes.jar", "R.txt"} | {
                "jni/" + ANDROID_SLICES[target][0] + "/libnolimesh.so" for target in targets}
            require(len(names) == len(set(names)) and set(names) == expected, "AAR contents differ from the expected slices")
            require(archive.testzip() is None, "AAR entry CRC mismatch")
            require(archive.read("AndroidManifest.xml") == aar_manifest(min_sdk), "AAR manifest differs from the recorded minSdk")
            libraries = {}
            for target in targets:
                info = archive.getinfo("jni/" + ANDROID_SLICES[target][0] + "/libnolimesh.so")
                require(info.compress_type == zipfile.ZIP_STORED, "AAR native library is compressed")
                local = data[info.header_offset:info.header_offset + 30]
                require(len(local) == 30 and local[:4] == b"PK\x03\x04", "AAR local header is invalid")
                name_length, extra_length = struct.unpack_from("<HH", local, 26)
                require((info.header_offset + 30 + name_length + extra_length) % PAGE == 0,
                        "AAR native library is not 16 KiB aligned")
                libraries[target] = archive.read(info)
                check_android_library(libraries[target], target)
            return libraries
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, OSError, KeyError):
        raise MobileError("AAR is corrupt or unreadable") from None


# --- iOS ---------------------------------------------------------------------

def ar_members(data):
    require(data[:8] == b"!<arch>\n", "iOS library is not a static archive")
    position = 8
    while position < len(data):
        header = data[position:position + 60]
        require(len(header) == 60 and header[58:60] == b"`\n", "Static archive header is corrupt")
        try:
            size = int(header[48:58].strip())
        except ValueError:
            raise MobileError("Static archive member size is corrupt") from None
        body = data[position + 60:position + 60 + size]
        require(size >= 0 and len(body) == size, "Static archive is truncated")
        name = header[:16].rstrip(b" ")
        if name.startswith(b"#1/"):
            try:
                length = int(name[3:])
            except ValueError:
                raise MobileError("Static archive member name is corrupt") from None
            name, body = body[:length].rstrip(b"\0"), body[length:]
        yield name.decode("utf-8", "replace"), body
        position += 60 + size + (size & 1)


def macho_build(data):
    """(cputype, platform, "major.minor") of a 64-bit Mach-O object, platform None if absent."""
    require(len(data) >= 32, "Mach-O object is truncated")
    cputype, _, _, ncmds, sizeofcmds = struct.unpack_from("<iiIII", data, 4)
    require(32 + sizeofcmds <= len(data), "Mach-O load commands are truncated")
    position = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, position)
        require(size >= 8 and position + size <= 32 + sizeofcmds, "Mach-O load command is corrupt")
        if cmd == LC_BUILD_VERSION:
            platform, minos = struct.unpack_from("<II", data, position + 8)
            return cputype & 0xFFFFFFFF, platform, "%d.%d" % (minos >> 16, (minos >> 8) & 0xFF)
        position += size
    return cputype & 0xFFFFFFFF, None, None


def check_ios_library(data, target, min_ios):
    platform, _ = IOS_SLICES[target]
    seen_go = False
    built = 0
    for name, body in ar_members(data):
        if body[:4] != b"\xcf\xfa\xed\xfe":
            continue
        cputype, actual, minos = macho_build(body)
        require(cputype == MACHO_ARM64, "iOS library " + target + " contains a non-arm64 object")
        if actual is not None:
            require(actual == platform, "iOS library platform does not match " + target)
            require(minos == min_ios, "iOS library minimum OS differs from the recorded minimum")
            built += 1
        seen_go = seen_go or name == "go.o"
    require(seen_go and built, "iOS library lacks the Go object or its build version")


def link_ios(xcframework, target, min_ios, workdir):
    """Links a test app executable against one XCFramework slice, referencing
    every exported function so dead stripping keeps the whole ABI, and returns
    its stripped size contribution in bytes. Needs macOS with Xcode."""
    sdk = "iphonesimulator" if IOS_SLICES[target][1] else "iphoneos"
    triple = "arm64-apple-ios" + min_ios + ("-simulator" if IOS_SLICES[target][1] else "")
    slice_dir = Path(xcframework) / target
    header = (slice_dir / "Headers" / "NoliMesh" / HEADER).read_bytes()
    names = header_functions(header)
    work = Path(workdir) / target
    work.mkdir(parents=True, exist_ok=True)
    (work / "app.c").write_text(
        "#include <NoliMesh/noli_mesh.h>\n#include <stdint.h>\n"
        "static void *const exports[] = {\n" + "".join("  (void *)" + name + ",\n" for name in names) + "};\n"
        "int main(int argc, char **argv) {\n  (void)argv;\n"
        "  if (noli_mesh_abi_version() != NOLI_MESH_ABI_VERSION) return 1;\n"
        "  return argc > 1000 ? (int)(uintptr_t)exports[argc % " + str(len(names)) + "] : 0;\n}\n")
    (work / "base.c").write_text("int main(void) { return 0; }\n")

    def tool(*args):
        result = subprocess.run(["xcrun", "--sdk", sdk] + list(args), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False)
        if result.returncode:
            sys.stderr.write(result.stdout.decode("utf-8", "replace")[-4000:])
        require(result.returncode == 0, "iOS link check failed for " + target + ": " + args[0])
        return result.stdout.decode("utf-8", "replace")

    sysroot = tool("--show-sdk-path").strip()
    common = ["clang", "-target", triple, "-isysroot", sysroot, "-O2", "-Wall", "-Werror", "-Wl,-dead_strip"]
    tool(*common, "-I", str(slice_dir / "Headers"), str(work / "app.c"), "-L", str(slice_dir), "-lnolimesh",
         *["-l" + library for library in IOS_LIBRARIES],
         *[flag for framework in IOS_FRAMEWORKS for flag in ("-framework", framework)], "-o", str(work / "app"))
    tool(*common, str(work / "base.c"), "-o", str(work / "base"))
    for name in ("app", "base"):
        tool("strip", "-o", str(work / (name + ".stripped")), str(work / name))
    contribution = (work / "app.stripped").stat().st_size - (work / "base.stripped").stat().st_size
    require(contribution > 0, "iOS link check linked no library code for " + target)
    return contribution



def xcframework_layout():
    files = {XCFRAMEWORK + "/Info.plist"}
    for target in IOS_SLICES:
        files |= {XCFRAMEWORK + "/" + target + "/libnolimesh.a",
                  XCFRAMEWORK + "/" + target + "/Headers/NoliMesh/" + HEADER,
                  XCFRAMEWORK + "/" + target + "/Headers/NoliMesh/module.modulemap"}
    return files


def check_xcframework(files, header):
    require({name for name in files if name.startswith(XCFRAMEWORK + "/")} == xcframework_layout(),
            "XCFramework contents differ from the expected slices")
    try:
        info = plistlib.loads(files[XCFRAMEWORK + "/Info.plist"])
    except Exception:
        raise MobileError("XCFramework Info.plist is corrupt") from None
    require(isinstance(info, dict) and info.get("CFBundlePackageType") == "XFWK", "XCFramework Info.plist is invalid")
    libraries = info.get("AvailableLibraries")
    require(isinstance(libraries, list) and len(libraries) == len(IOS_SLICES), "XCFramework does not list exactly two slices")
    by_id = {library.get("LibraryIdentifier"): library for library in libraries if isinstance(library, dict)}
    for target, (_, variant) in IOS_SLICES.items():
        library = by_id.get(target)
        require(library is not None and library.get("LibraryPath") == "libnolimesh.a" and library.get("HeadersPath") == "Headers"
                and library.get("SupportedArchitectures") == ["arm64"] and library.get("SupportedPlatform") == "ios"
                and library.get("SupportedPlatformVariant") == variant, "XCFramework slice " + target + " is invalid")
        require(files[XCFRAMEWORK + "/" + target + "/Headers/NoliMesh/" + HEADER] == header, "XCFramework header differs")
        require(files[XCFRAMEWORK + "/" + target + "/Headers/NoliMesh/module.modulemap"] == modulemap(),
                "XCFramework module map differs")


def modulemap():
    return b'module NoliMesh {\n  header "noli_mesh.h"\n  export *\n}\n'


# --- Archives and manifests --------------------------------------------------

def read_archive(data):
    """Regular files of a release tar.gz by name; rejects anything unsafe."""
    files = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive:
                name = member.name
                require(member.isfile(), "Archive contains a non-regular file")
                require(name and not name.startswith("/") and "\\" not in name
                        and all(part not in ("", ".", "..") for part in name.split("/")), "Archive contains an unsafe path")
                require(name not in files, "Archive contains duplicate paths")
                total += member.size
                require(total <= UNPACKED_LIMIT, "Archive exceeds the unpacked size limit")
                files[name] = archive.extractfile(member).read()
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        raise MobileError("Archive is corrupt or unreadable") from None
    return files


def contracts(abi):
    return {"desktop_ipc": None, "mesh_wire": 1, "state": 1, "mobile_c_abi": abi}


def package(platform, version, tag, commit, abi, files, slices, toolchain, tailscale_version, pin, build, minimum=None):
    """(manifest, archive bytes) for files that already passed the build gates.
    `pin` is the tailscale pin-test record: {"result": ..., "host": ...}."""
    from build import archive_bytes
    spec = PLATFORMS[platform]
    compressed = archive_bytes(files)
    inventory = [record(name, data) for name, data in sorted(files.items())]
    by_name = {item["filename"]: item for item in inventory}
    manifest = {"schema_version": SCHEMA_VERSION, "kind": "mobile", "target": platform,
                "version": version, "tag": tag, "source_commit": commit, "contracts": contracts(abi),
                "archive": record(spec["archive"], compressed),
                "package": {"filename": spec["package"], "format": spec["format"]},
                "header": by_name[HEADER], "license": by_name["LICENSE"], "sbom": by_name["sbom.spdx.json"],
                "notices": [item for item in inventory if item["filename"].startswith("notices/")],
                "files": inventory, "slices": slices, "toolchain": toolchain,
                "minimum": MINIMUM[platform] if minimum is None else minimum,
                "tailscale": {"module": "tailscale.com", "version": tailscale_version, "pin_test": dict(pin, name=PIN_TEST)},
                "gates": {gate: "pass" for gate in GATES[platform]}, "build": build, "signing": "unsigned",
                "link": {"single_go_runtime": True, "statement": SINGLE_GO_RUNTIME,
                         "ios_frameworks": IOS_FRAMEWORKS, "ios_libraries": IOS_LIBRARIES}}
    return manifest, compressed


def check_minimum(platform, value):
    if platform == "ios":
        require(isinstance(value, str) and IOS_VERSION.fullmatch(value), "iOS minimum must be MAJOR.MINOR")
    else:
        require(type(value) is int and value > 0, "Android minimum must be an API level")


def below_minimum(platform, app_minimum, package_minimum):
    """True when an app declaring `app_minimum` targets an OS older than the package supports."""
    if platform == "ios":
        parts = str(app_minimum).split(".")
        require(1 <= len(parts) <= 3 and all(part.isdigit() for part in parts), "App iOS minimum is not a version")
        app = tuple(int(part) for part in parts) + (0,) * (3 - len(parts))
        return app < tuple(int(part) for part in package_minimum.split(".")) + (0,)
    require(str(app_minimum).isdigit(), "App Android minimum is not an API level")
    return int(app_minimum) < package_minimum


def validate(manifest, archive, platform, version, tag, commit, abi, minimum=None):
    """Checks a platform manifest and its archive bytes; returns the archive's files.
    Everything a consumer relies on is re-derived from the bytes, not trusted.
    `minimum`, when given (the publisher), is the source's declared minimum OS."""
    spec = PLATFORMS[platform]
    require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == SCHEMA_VERSION, "Unsupported mobile manifest schema")
    require(manifest.get("kind") == "mobile" and manifest.get("target") == platform, "Mobile manifest is for a different target")
    require(manifest.get("version") == version and manifest.get("tag") == tag, "Mobile manifest version/tag mismatch")
    require(isinstance(commit, str) and SHA.fullmatch(commit) and manifest.get("source_commit") == commit, "Mobile manifest source commit mismatch")
    require(type(abi) is int and abi > 0, "Required mobile_c_abi is invalid")
    found = manifest.get("contracts")
    expected = contracts(abi)
    require(isinstance(found, dict) and set(found) == set(expected)
            and all(type(found[key]) is type(value) and found[key] == value for key, value in expected.items()),
            "Mobile manifest contracts differ from the required mobile_c_abi " + str(abi))
    check_record(manifest.get("archive"), archive, spec["archive"], "Mobile archive")
    files = read_archive(archive)
    inventory = manifest.get("files")
    require(isinstance(inventory, list) and inventory, "Mobile file inventory is missing")
    names = [item.get("filename") if isinstance(item, dict) else None for item in inventory]
    require(len(names) == len(set(names)) and set(names) == set(files), "Mobile file inventory differs from the archive")
    for item in inventory:
        check_record(item, files[item["filename"]], item["filename"], "Mobile file")
    by_name = {item["filename"]: item for item in inventory}
    for key, name in (("header", HEADER), ("license", "LICENSE"), ("sbom", "sbom.spdx.json")):
        require(manifest.get(key) == by_name.get(name), "Mobile " + key + " record differs from the inventory")
    require(header_abi(files[HEADER]) == abi, "Packaged header declares a different mobile_c_abi")
    require(parse_json(files["sbom.spdx.json"], "SBOM").get("spdxVersion") == "SPDX-2.3", "SBOM must use SPDX 2.3")
    notices = manifest.get("notices")
    archived = sorted(name for name in files if name.startswith("notices/"))
    require(isinstance(notices, list) and notices and notices == [by_name[name] for name in archived], "Mobile notice inventory mismatch")
    require(manifest.get("package") == {"filename": spec["package"], "format": spec["format"]}, "Mobile package record is invalid")
    toolchain = manifest.get("toolchain")
    require(isinstance(toolchain, dict) and all(toolchain.get(key) not in (None, "") for key in TOOLCHAIN[platform]),
            "Mobile toolchain record is incomplete")
    declared = manifest.get("minimum")
    check_minimum(platform, declared)
    require(minimum is None or (type(declared) is type(minimum) and declared == minimum),
            "Mobile manifest minimum differs from the source's declared minimum")
    tailscale = manifest.get("tailscale")
    require(isinstance(tailscale, dict) and tailscale.get("module") == "tailscale.com"
            and isinstance(tailscale.get("version"), str) and tailscale["version"].startswith("v"), "Tailscale version record is missing")
    pin = tailscale.get("pin_test")
    require(isinstance(pin, dict) and pin.get("name") == PIN_TEST and pin.get("result") == "pass",
            "Tailscale pin test did not pass")
    gates = manifest.get("gates")
    require(gates == {gate: "pass" for gate in GATES[platform]}, "Mobile publication gates did not all pass")
    link = manifest.get("link")
    require(isinstance(link, dict) and link.get("single_go_runtime") is True and link.get("statement") == SINGLE_GO_RUNTIME,
            "Mobile manifest lacks the single Go runtime requirement")
    require(manifest.get("signing") == "unsigned", "Core mobile libraries must be unsigned")
    slices = manifest.get("slices")
    require(isinstance(slices, list) and [s.get("target") if isinstance(s, dict) else None for s in slices] == list(spec["targets"]),
            "Mobile slices differ from " + ", ".join(spec["targets"]))
    for item in slices:
        require(type(item.get("app_contribution_bytes")) is int and item["app_contribution_bytes"] > 0, "Slice size record is missing")
    if platform == "ios":
        check_xcframework(files, files[HEADER])
        for item in slices:
            name = XCFRAMEWORK + "/" + item["target"] + "/libnolimesh.a"
            check_record(item.get("library"), files[name], name, "iOS slice")
            check_ios_library(files[name], item["target"], declared)
        require(set(files) == xcframework_layout() | {HEADER, "LICENSE", "sbom.spdx.json"} | set(archived),
                "iOS archive contains unexpected files")
    else:
        require(AAR in files, "Android archive lacks the AAR")
        libraries = read_aar(files[AAR], spec["targets"], declared)
        for item in slices:
            abi = ANDROID_SLICES[item["target"]][0]
            library = item.get("library")
            name = "jni/" + abi + "/libnolimesh.so"
            require(isinstance(library, dict) and library.get("container") == AAR, "Android slice container is invalid")
            check_record({key: value for key, value in library.items() if key != "container"}, libraries[item["target"]], name, "Android slice")
            require(item.get("abi") == abi and item.get("load_alignment") == PAGE, "Android slice metadata is invalid")
        require(set(files) == {AAR, HEADER, "LICENSE", "sbom.spdx.json"} | set(archived), "Android archive contains unexpected files")
    return files


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "minimum" and args[1] in MINIMUM:
        print(MINIMUM[args[1]])
        return
    phase = 0
    if len(args) >= 2 and args[-2] == "--phase":
        phase, args = int(args[-1]), args[:-2]
    require(len(args) >= 4 and args[0] == "aar", "usage: mobile.py minimum {ios|android} | aar OUT.aar MIN_SDK ABI=LIB.so... [--phase N]")
    libraries = {}
    for spec in args[3:]:
        abi, path = spec.split("=", 1)
        with open(path, "rb") as source:
            libraries[abi] = source.read()
    with open(args[1], "wb") as out:
        out.write(build_aar(libraries, int(args[2]), phase))


if __name__ == "__main__":
    try:
        main()
    except MobileError as error:
        print("mobile.py: " + str(error), file=sys.stderr)
        sys.exit(1)
