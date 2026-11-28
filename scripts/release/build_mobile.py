#!/usr/bin/env python3
"""Build a mobile release package from one source revision; Python standard library only.

  build_mobile.py ios --release       # tagged CI pipeline: version = tag
  build_mobile.py android --dry-run   # branch pipeline: never publishable

Runs the platform build script (scripts/mobile/build-<platform>.sh, which
gates on exports, SSH/desktop exclusion and, for Android, 16 KiB alignment),
the tailscale.com pin test and, for iOS, a link check per slice. Then writes
dist/<platform>/noli-mesh-<platform>.tar.gz and manifest-<platform>.json with
the library, header, LICENSE, linked-module notices and an SPDX SBOM.

A dry run records version 0.0.0-dry-run and no tag, which the publisher
refuses, so its output can be exercised by consumers but never published.
"""

import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

import build
from build import ReleaseError, ROOT, json_bytes, module_info, module_notices, objects, public, run, spdx
import mobile

DRY_RUN_VERSION = mobile.DRY_RUN_VERSION
MIN_IOS = mobile.MINIMUM["ios"]
MIN_SDK = mobile.MINIMUM["android"]
NDK_VERSION = "30.0.16248370"
BUILD_TOOLS_VERSION = "36.0.0"
GO_FLAGS = "-mod=readonly -buildvcs=false"
SETTINGS = ("-buildmode", "-compiler", "-trimpath", "CGO_ENABLED", "GOOS", "GOARCH", "GOARM64", "GOAMD64")


def identity(mode):
    if mode == "--release":
        tag, commit, created = build.release_identity()
        return tag[1:], tag, commit, created
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        raise ReleaseError("A tag pipeline must build a release, not a dry run")
    commit = run(["git", "rev-parse", "HEAD"]).strip()
    if os.environ.get("GITHUB_SHA", commit) != commit:
        raise ReleaseError("CI source commit differs from checked-out source")
    return DRY_RUN_VERSION, None, commit, build.commit_time(commit)


def pin_test(environment):
    """Runs the tailscale.com pin-and-test check on this host: must pass."""
    result = subprocess.run(["go", "test", "-json", "-count=1", "-run", "^" + mobile.PIN_TEST + "$", "./mesh"],
                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment, check=False)
    actions = set()
    for event in objects(result.stdout.decode("utf-8", "replace")):
        if isinstance(event, dict) and event.get("Test") == mobile.PIN_TEST and event.get("Action") in ("pass", "fail", "skip"):
            actions.add(event["Action"])
    if result.returncode or actions - {"pass"}:
        raise ReleaseError("The tailscale.com pin test failed: " + mobile.PIN_TEST)
    if actions != {"pass"}:
        raise ReleaseError("The tailscale.com pin test did not pass: " + mobile.PIN_TEST)
    return "pass"


def first_line(args, env=None):
    # NDK clang names its source as "(https://android.googlesource.com/... <rev>)";
    # keep the revision, drop the URL, which public() would treat as a path.
    line = run(args, env).splitlines()[0].strip()
    return public(re.sub(r"\(https://[^\s()]+/([A-Za-z0-9_.-]+) ([0-9a-f]{7,40})\)", r"(\1 \2)", line))


def properties(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def library_modules(data, toolchain):
    modules, settings = module_info(mobile.go_modinfo(data).splitlines())
    if toolchain.encode() not in data:
        raise ReleaseError("Library was not built by the selected Go toolchain")
    return modules, {key: public(settings[key]) for key in SETTINGS if key in settings}


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in mobile.PLATFORMS or sys.argv[2] not in ("--release", "--dry-run"):
        raise ReleaseError("Usage: build_mobile.py {ios|android} {--release|--dry-run}")
    target, mode = sys.argv[1], sys.argv[2]
    spec = mobile.PLATFORMS[target]
    version, tag, commit, created = identity(mode)
    if os.environ.get("GOFLAGS"):
        raise ReleaseError("GOFLAGS must be unset; the release build sets its own flags")
    environment = json.loads(run(["go", "env", "-json", "GOVERSION", "GOROOT", "GOEXPERIMENT", "GOHOSTOS", "GOHOSTARCH"]))
    toolchain_go = environment["GOVERSION"]
    pin = pin_test(None)
    if mode == "--release" and pin != "pass":
        raise ReleaseError("A release requires the tailscale.com pin test to run and pass")
    header = (ROOT / "bindings" / "c" / mobile.HEADER).read_bytes()
    abi = mobile.header_abi(header)
    env = dict(os.environ, GOFLAGS=GO_FLAGS)
    files = {}
    slices = []
    with tempfile.TemporaryDirectory(prefix="noli-mesh-mobile-") as temporary:
        out = Path(temporary) / "out"
        if target == "ios":
            if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
                raise ReleaseError("iOS packages build on macOS arm64 with Xcode")
            env.update(OUT=str(out))
            subprocess.run(["bash", str(ROOT / "scripts/mobile/build-ios.sh")], cwd=ROOT, env=env, check=True)
            xcframework = out / mobile.XCFRAMEWORK
            for path in sorted(xcframework.rglob("*")):
                if path.is_file():
                    files[mobile.XCFRAMEWORK + "/" + path.relative_to(xcframework).as_posix()] = path.read_bytes()
            libraries = {name: files[mobile.XCFRAMEWORK + "/" + name + "/libnolimesh.a"] for name in spec["targets"]}
            xcode = run(["xcodebuild", "-version"]).splitlines()
            toolchain = {"go_version": toolchain_go, "xcode_version": public(xcode[0]), "xcode_build": public(xcode[1]),
                         "clang_version": first_line(["xcrun", "--sdk", "iphoneos", "clang", "--version"])}
            for sdk in ("iphoneos", "iphonesimulator"):
                toolchain[sdk + "_sdk"] = (run(["xcrun", "--sdk", sdk, "--show-sdk-version"]).strip() + " ("
                                           + run(["xcrun", "--sdk", sdk, "--show-sdk-build-version"]).strip() + ")")
            for name in spec["targets"]:
                mobile.check_ios_library(libraries[name], name, MIN_IOS)
                contribution = mobile.link_ios(xcframework, name, MIN_IOS, Path(temporary) / "link")
                print("PASS link " + name + ": " + str(contribution) + " stripped bytes in a test app")
                slices.append({"target": name, "library": mobile.record(mobile.XCFRAMEWORK + "/" + name + "/libnolimesh.a", libraries[name]),
                               "app_contribution_bytes": contribution})
            goos, goarches = "ios", ["arm64"]
        else:
            android_home = os.environ.get("ANDROID_HOME", "/opt/homebrew/share/android-commandlinetools")
            ndk = Path(os.environ.get("ANDROID_NDK", android_home + "/ndk/" + NDK_VERSION))
            zipalign = Path(os.environ.get("ZIPALIGN", android_home + "/build-tools/" + BUILD_TOOLS_VERSION + "/zipalign"))
            ndk_properties = properties(ndk / "source.properties")
            tools_properties = properties(zipalign.parent / "source.properties")
            if ndk_properties.get("Pkg.Revision") != NDK_VERSION or tools_properties.get("Pkg.Revision") != BUILD_TOOLS_VERSION:
                raise ReleaseError("Android NDK " + NDK_VERSION + " and build-tools " + BUILD_TOOLS_VERSION + " are required")
            env.update(OUT=str(out), ANDROID_NDK=str(ndk), ZIPALIGN=str(zipalign))
            subprocess.run(["bash", str(ROOT / "scripts/mobile/build-android.sh")], cwd=ROOT, env=env, check=True)
            files[mobile.AAR] = (out / mobile.AAR).read_bytes()
            libraries = mobile.read_aar(files[mobile.AAR], spec["targets"], MIN_SDK)
            host = platform.system().lower() + "-x86_64"
            clang = ndk / "toolchains/llvm/prebuilt" / host / "bin/clang"
            toolchain = {"go_version": toolchain_go, "ndk_revision": NDK_VERSION, "ndk_release": ndk_properties.get("Pkg.ReleaseName", ""),
                         "clang_version": first_line([str(clang), "--version"]),
                         "build_tools": BUILD_TOOLS_VERSION}
            for name in spec["targets"]:
                abi_name = mobile.ANDROID_SLICES[name][0]
                library = mobile.record("jni/" + abi_name + "/libnolimesh.so", libraries[name])
                library["container"] = mobile.AAR
                # Stored uncompressed and page-aligned in the APK: the app grows by the file size.
                slices.append({"target": name, "abi": abi_name, "library": library,
                               "load_alignment": mobile.PAGE, "app_contribution_bytes": len(libraries[name])})
            goos, goarches = "android", ["arm64", "amd64"]

        evidence = [library_modules(libraries[name], toolchain_go) for name in spec["targets"]]
        dependencies = [m for m in evidence[0][0] if m["kind"] == "dep"]
        if any([m for m in modules if m["kind"] == "dep"] != dependencies for modules, _ in evidence):
            raise ReleaseError("Mobile slices link different Go modules")
        tailscale = [m for m in dependencies if m["path"] == "tailscale.com"]
        if len(tailscale) != 1 or "replacement" in tailscale[0]:
            raise ReleaseError("Mobile library must link exactly one unreplaced tailscale.com")
        list_env = dict(os.environ, GOOS=goos, GOARCH="arm64", CGO_ENABLED="1")
        packages = list(objects(run(["go", "list", "-mod=readonly", "-deps", "-json", "./bindings/c"], list_env)))
        notices, module_files = module_notices(packages, dependencies, "Noli Mesh Core mobile library")
        files.update(notices)
        files.update(build.license_files(environment["GOROOT"]))
        files[mobile.HEADER] = header
        for name, (_, settings) in zip(spec["targets"], evidence):
            next(item for item in slices if item["target"] == name)["build_settings"] = settings
        host = environment["GOHOSTOS"] + "/" + environment["GOHOSTARCH"]
        build_record = {"go_version": toolchain_go, "goos": goos, "goarch": goarches, "go_flags": GO_FLAGS,
                        "go_experiment": public(environment["GOEXPERIMENT"]), "host": host, "toolchain": toolchain}
        files["sbom.spdx.json"] = json_bytes(spdx(version, commit, target, created, toolchain_go,
                                                  dependencies, files, module_files, build_record))
        manifest, compressed = mobile.package(target, version, tag, commit, abi, files, slices, toolchain,
                                              tailscale[0]["version"], {"result": pin, "host": host}, build_record)
        # The publisher and consumers repeat this; a package that fails it is never written.
        mobile.validate(manifest, compressed, target, version, tag, commit, abi,
                        mobile.MINIMUM[target])
        build.write_outputs(ROOT / "dist" / target, [(spec["archive"], compressed), (spec["manifest"], json_bytes(manifest))])
    for item in slices:
        print(item["target"] + ": library " + str(item["library"]["size"]) + " bytes, app contribution "
              + str(item["app_contribution_bytes"]) + " bytes")
    print("Built " + target + " " + version + " (mobile_c_abi " + str(abi) + ", minimum " + str(mobile.MINIMUM[target])
          + ", tailscale.com " + tailscale[0]["version"] + ", pin test " + pin + "): dist/" + target + "/" + spec["archive"])


if __name__ == "__main__":
    try:
        main()
    except (ReleaseError, mobile.MobileError) as error:
        print("Mobile artifact build failed: " + str(error), file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        print("Mobile artifact build failed: " + Path(error.cmd[-1]).name + " exited " + str(error.returncode), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration):
        print("Mobile artifact build failed; invalid or unavailable build inputs.", file=sys.stderr)
        sys.exit(1)
