#!/usr/bin/env python3
"""Behaviour of the mobile package checks shared by the publisher and consumers:
python3 -m unittest discover -s scripts/release -p '*_test.py'

Fixtures are small synthetic libraries with real ELF / Mach-O / static-archive /
AAR / XCFramework structure, so every rejection below is decided by the same
parsers that check real artifacts (scripts/mobile/check-16k-controls.sh covers
the NDK readelf and zipalign gate itself)."""

import argparse
import io
import os
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import threading
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mobile  # noqa: E402
import mobile_consumer  # noqa: E402
import publish  # noqa: E402
from mobile import MobileError  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
ABI = 2


def header(abi=ABI):
    return (b"#define NOLI_MESH_ABI_VERSION %du\n" % abi
            + b"".join(b"int32_t noli_mesh_f%s(void);\n" % bytes([97 + i]) for i in range(18)))


def elf(machine, align=mobile.PAGE):
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, 3, machine, 1)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HHH", data, 52, 64, 56, 2)
    for offset in (0, align):
        data += struct.pack("<IIQQQQQQ", 1, 5, offset, offset, offset, 16, 16, align)
    return bytes(data) + b"library for machine %d" % machine


def macho(platform):
    command = struct.pack("<IIIIII", mobile.LC_BUILD_VERSION, 24, platform, 17 << 16, 27 << 16, 0)
    return struct.pack("<IiiIIIII", 0xFEEDFACF, mobile.MACHO_ARM64, 0, 1, 1, len(command), 0, 0) + command


def static_archive(platform):
    data = b"!<arch>\n"
    for name, body in ((b"go.o", macho(platform)), (b"000000.o", macho(platform))):
        data += (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"644".ljust(8)
                 + str(len(body)).encode().ljust(10) + b"`\n" + body + b"\n" * (len(body) & 1))
    return data


def info_plist():
    libraries = []
    for target, (_, variant) in mobile.IOS_SLICES.items():
        library = {"BinaryPath": "libnolimesh.a", "HeadersPath": "Headers", "LibraryIdentifier": target,
                   "LibraryPath": "libnolimesh.a", "SupportedArchitectures": ["arm64"], "SupportedPlatform": "ios"}
        if variant:
            library["SupportedPlatformVariant"] = variant
        libraries.append(library)
    return plistlib.dumps({"AvailableLibraries": libraries, "CFBundlePackageType": "XFWK", "XCFrameworkFormatVersion": "1.0"})


def fixture(platform, abi=ABI, tag="v1.2.3", pin="pass", edit=None, ios_libraries=None, android_libraries=None, minimum=None):
    """(manifest, archive) built exactly as build_mobile.py packages a release;
    `edit(files)` changes package contents before hashing (an honest manifest
    describing a broken package)."""
    version = tag[1:] if tag else mobile.DRY_RUN_VERSION
    files = {mobile.HEADER: header(abi), "LICENSE": b"MIT\n", "notices/GO-LICENSE": b"BSD\n",
             "sbom.spdx.json": mobile.json_bytes({"spdxVersion": "SPDX-2.3"})}
    slices = []
    if platform == "ios":
        libraries = ios_libraries or {target: static_archive(code) for target, (code, _) in mobile.IOS_SLICES.items()}
        files[mobile.XCFRAMEWORK + "/Info.plist"] = info_plist()
        for target in mobile.IOS_SLICES:
            base = mobile.XCFRAMEWORK + "/" + target + "/"
            files[base + "libnolimesh.a"] = libraries[target]
            files[base + "Headers/NoliMesh/" + mobile.HEADER] = header(abi)
            files[base + "Headers/NoliMesh/module.modulemap"] = mobile.modulemap()
            slices.append({"target": target, "library": mobile.record(base + "libnolimesh.a", libraries[target]),
                           "app_contribution_bytes": 1000})
        toolchain = {"go_version": "go1.27.2", "xcode_version": "Xcode 27.0", "xcode_build": "Build version 27A266a",
                     "iphoneos_sdk": "27.0", "iphonesimulator_sdk": "27.0", "clang_version": "clang"}
    else:
        libraries = android_libraries or {target: elf(machine) for target, (_, machine) in mobile.ANDROID_SLICES.items()}
        files[mobile.AAR] = mobile.build_aar({mobile.ANDROID_SLICES[t][0]: data for t, data in libraries.items()},
                                             mobile.MINIMUM["android"])
        for target, (abi_name, _) in mobile.ANDROID_SLICES.items():
            library = dict(mobile.record("jni/" + abi_name + "/libnolimesh.so", libraries[target]), container=mobile.AAR)
            slices.append({"target": target, "abi": abi_name, "library": library,
                           "load_alignment": mobile.PAGE, "app_contribution_bytes": len(libraries[target])})
        toolchain = {"go_version": "go1.27.1", "ndk_revision": "30.0.16248370", "ndk_release": "r30",
                     "clang_version": "clang", "build_tools": "36.0.0"}
    if edit:
        edit(files)
    return mobile.package(platform, version, tag, COMMIT, abi, files, slices, toolchain, "v1.102.5",
                          {"result": pin, "host": "darwin/arm64"}, {"go_version": "go1.27.2"}, minimum)


def check(platform, manifest, archive, abi=ABI, tag="v1.2.3", minimum=None):
    version = tag[1:] if tag else mobile.DRY_RUN_VERSION
    return mobile.validate(manifest, archive, platform, version, tag, COMMIT, abi, minimum)


class PackageTest(unittest.TestCase):
    def test_valid_packages_pass(self):
        # Positive control: every rejection below differs from this in one way.
        for platform in mobile.PLATFORMS:
            with self.subTest(platform=platform):
                manifest, archive = fixture(platform)
                files = check(platform, manifest, archive)
                self.assertIn(mobile.HEADER, files)

    def test_wrong_mobile_c_abi_is_rejected(self):
        for platform in mobile.PLATFORMS:
            manifest, archive = fixture(platform)
            with self.subTest(platform=platform), self.assertRaisesRegex(MobileError, "mobile_c_abi %d" % (ABI + 1)):
                check(platform, manifest, archive, abi=ABI + 1)
        # The packaged header, not just the manifest field, must declare it.
        manifest, archive = fixture("android", edit=lambda files: files.update({mobile.HEADER: header(ABI + 1)}))
        with self.assertRaisesRegex(MobileError, "header declares a different mobile_c_abi"):
            check("android", manifest, archive)

    def test_wrong_android_slice_is_rejected(self):
        swapped = {"android-arm64-v8a": elf(62), "android-x86_64": elf(183)}
        manifest, archive = fixture("android", android_libraries=swapped)
        with self.assertRaisesRegex(MobileError, "architecture does not match android-arm64-v8a"):
            check("android", manifest, archive)

    def test_wrong_ios_slice_is_rejected(self):
        swapped = {"ios-arm64": static_archive(7), "ios-arm64-simulator": static_archive(2)}
        manifest, archive = fixture("ios", ios_libraries=swapped)
        with self.assertRaisesRegex(MobileError, "platform does not match ios-arm64"):
            check("ios", manifest, archive)

    def test_missing_or_extra_slice_is_rejected(self):
        manifest, archive = fixture("ios", edit=lambda files: files.pop(mobile.XCFRAMEWORK + "/ios-arm64-simulator/libnolimesh.a"))
        with self.assertRaises(MobileError):
            check("ios", manifest, archive)
        manifest, archive = fixture("ios")
        manifest["slices"] = manifest["slices"][:1]
        with self.assertRaisesRegex(MobileError, "slices differ"):
            check("ios", manifest, archive)

    def test_corrupt_xcframework_is_rejected(self):
        def corrupt_plist(files):
            files[mobile.XCFRAMEWORK + "/Info.plist"] = files[mobile.XCFRAMEWORK + "/Info.plist"][:-40]
        manifest, archive = fixture("ios", edit=corrupt_plist)
        with self.assertRaisesRegex(MobileError, "Info.plist is corrupt"):
            check("ios", manifest, archive)

        def truncate_library(files):
            name = mobile.XCFRAMEWORK + "/ios-arm64/libnolimesh.a"
            files[name] = files[name][:70]
        manifest, archive = fixture("ios", edit=truncate_library)
        with self.assertRaises(MobileError):
            check("ios", manifest, archive)

    def test_corrupt_aar_is_rejected(self):
        manifest, archive = fixture("android", edit=lambda files: files.update({mobile.AAR: files[mobile.AAR][:-200]}))
        with self.assertRaisesRegex(MobileError, "AAR is corrupt"):
            check("android", manifest, archive)

        def flip_library_byte(files):
            aar = bytearray(files[mobile.AAR])
            with zipfile.ZipFile(io.BytesIO(bytes(aar))) as zipped:
                info = zipped.getinfo("jni/x86_64/libnolimesh.so")
            name_length, extra_length = struct.unpack_from("<HH", aar, info.header_offset + 26)
            aar[info.header_offset + 30 + name_length + extra_length + 70] ^= 0xFF
            files[mobile.AAR] = bytes(aar)
        manifest, archive = fixture("android", edit=flip_library_byte)
        with self.assertRaisesRegex(MobileError, "CRC"):
            check("android", manifest, archive)

    def test_corrupt_download_is_rejected(self):
        for platform in mobile.PLATFORMS:
            manifest, archive = fixture(platform)
            middle = len(archive) // 2
            damaged = archive[:middle] + bytes([archive[middle] ^ 1]) + archive[middle + 1:]
            with self.subTest(platform=platform), self.assertRaisesRegex(MobileError, "SHA-256 mismatch"):
                check(platform, manifest, damaged)

    def test_4k_aligned_library_is_rejected(self):
        libraries = {"android-arm64-v8a": elf(183, align=4096), "android-x86_64": elf(62)}
        manifest, archive = fixture("android", android_libraries=libraries)
        with self.assertRaisesRegex(MobileError, "below 16 KiB"):
            check("android", manifest, archive)

    def test_misaligned_aar_entry_is_rejected(self):
        def misalign(files):
            libraries = {abi: elf(machine) for abi, machine in (("arm64-v8a", 183), ("x86_64", 62))}
            files[mobile.AAR] = mobile.build_aar(libraries, 26, phase=4096)
        manifest, archive = fixture("android", edit=misalign)
        with self.assertRaisesRegex(MobileError, "not 16 KiB aligned"):
            check("android", manifest, archive)

    def test_dry_run_and_unpinned_packages_are_not_releases(self):
        manifest, archive = fixture("ios", tag=None)
        check("ios", manifest, archive, tag=None)  # control: a valid dry run
        with self.assertRaisesRegex(MobileError, "version/tag mismatch"):
            check("ios", manifest, archive)
        manifest, archive = fixture("ios", pin="absent")
        with self.assertRaisesRegex(MobileError, "pin test did not pass"):
            check("ios", manifest, archive)

    def test_declared_minimum_must_match_the_libraries_and_the_source(self):
        # A manifest cannot claim an older OS than the libraries were built for.
        manifest, archive = fixture("ios", minimum="16.4")
        with self.assertRaisesRegex(MobileError, "minimum OS differs"):
            check("ios", manifest, archive)
        manifest, archive = fixture("android", minimum=24)
        with self.assertRaisesRegex(MobileError, "AAR manifest differs from the recorded minSdk"):
            check("android", manifest, archive)
        # The publisher also requires the source's single declared minimum.
        for platform, other in (("ios", "18.0"), ("android", 28)):
            manifest, archive = fixture(platform)
            check(platform, manifest, archive, minimum=mobile.MINIMUM[platform])  # control
            with self.subTest(platform=platform), self.assertRaisesRegex(MobileError, "source's declared minimum"):
                check(platform, manifest, archive, minimum=other)


class ConsumerTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.mirror = self.root / "mirror"
        self.mirror.mkdir()
        self.lock = {"schema_version": 1, "registry": mobile_consumer.REGISTRY + "1.2.3", "version": "1.2.3",
                     "tag": "v1.2.3", "source_commit": COMMIT, "mobile_c_abi": ABI, "platforms": {}}
        for platform, spec in mobile.PLATFORMS.items():
            manifest, archive = fixture(platform)
            raw = mobile.json_bytes(manifest)
            (self.mirror / spec["manifest"]).write_bytes(raw)
            (self.mirror / spec["archive"]).write_bytes(archive)
            self.lock["platforms"][platform] = {"manifest": mobile.record(spec["manifest"], raw),
                                                "archive": mobile.record(spec["archive"], archive),
                                                "targets": list(spec["targets"])}

    def tearDown(self):
        self.directory.cleanup()

    def source(self, **options):
        return mobile_consumer.Source(self.lock["registry"], **options)

    def test_locked_packages_verify_and_extract(self):
        for platform in mobile.PLATFORMS:
            _, files = mobile_consumer.verify(self.lock, platform, self.source(mirror=self.mirror))
            mobile_consumer.extract(files, self.root / "out" / platform, self.lock["platforms"][platform]["archive"]["sha256"])
            self.assertEqual((self.root / "out" / platform / mobile.HEADER).read_bytes(), header())
            self.assertTrue((self.root / "out" / platform).is_symlink())

    def test_lock_requiring_another_abi_or_target_is_rejected(self):
        self.lock["mobile_c_abi"] = ABI + 1
        with self.assertRaisesRegex(MobileError, "mobile_c_abi %d" % (ABI + 1)):
            mobile_consumer.verify(self.lock, "android", self.source(mirror=self.mirror))
        self.lock["mobile_c_abi"] = ABI
        self.lock["platforms"]["ios"]["targets"] = ["ios-arm64", "ios-x86_64-simulator"]
        with self.assertRaisesRegex(MobileError, "targets differ"):
            mobile_consumer.verify(self.lock, "ios", self.source(mirror=self.mirror))

    def test_corrupt_download_cache_and_missing_files_are_rejected(self):
        cache = self.root / "cache"
        mobile_consumer.verify(self.lock, "android", self.source(mirror=self.mirror, cache=cache))
        pin = self.lock["platforms"]["android"]["archive"]
        # Offline reuse of verified cache entries works ...
        mobile_consumer.verify(self.lock, "android", self.source(cache=cache, offline=True))
        # ... a corrupted entry is refused, never re-verified into use.
        entry = cache / pin["sha256"]
        cached = entry.read_bytes()
        entry.write_bytes(cached[:-1] + bytes([cached[-1] ^ 1]))
        with self.assertRaisesRegex(MobileError, "Cache entry .* is corrupt"):
            mobile_consumer.verify(self.lock, "android", self.source(cache=cache, offline=True))
        entry.unlink()
        with self.assertRaisesRegex(MobileError, "--offline forbids a download"):
            mobile_consumer.verify(self.lock, "android", self.source(cache=cache, offline=True))
        archive = self.mirror / pin["filename"]
        archive.write_bytes(archive.read_bytes() + b"x")
        with self.assertRaisesRegex(MobileError, "Downloaded noli-mesh-android.tar.gz size mismatch"):
            mobile_consumer.verify(self.lock, "android", self.source(mirror=self.mirror))
        archive.unlink()
        with self.assertRaisesRegex(MobileError, "missing"):
            mobile_consumer.verify(self.lock, "android", self.source(mirror=self.mirror))

    def test_failed_verification_keeps_the_previous_extraction(self):
        _, files = mobile_consumer.verify(self.lock, "ios", self.source(mirror=self.mirror))
        destination = self.root / "out"
        mobile_consumer.extract(files, destination, self.lock["platforms"]["ios"]["archive"]["sha256"])
        (self.mirror / "noli-mesh-ios.tar.gz").write_bytes(b"corrupt")
        with self.assertRaises(MobileError):
            mobile_consumer.verify(self.lock, "ios", self.source(mirror=self.mirror))
        self.assertEqual((destination / mobile.HEADER).read_bytes(), header())

    def fetch(self, platform, app_minimum, dest):
        lock = self.root / "lock.json"
        lock.write_bytes(mobile.json_bytes(self.lock))
        mobile_consumer.fetch_command(argparse.Namespace(
            lock=str(lock), platform=platform, dest=str(dest), mirror=str(self.mirror), cache=None,
            offline=False, link_check=False, app_minimum=app_minimum))

    def test_app_below_the_package_minimum_is_refused(self):
        for platform, too_low, enough in (("ios", "16.4", "17.0"), ("ios", "16", "18.2.1"), ("android", "24", "26"), ("android", "25", "35")):
            with self.subTest(platform=platform, app=too_low):
                dest = self.root / ("app-" + platform + "-" + too_low)
                with self.assertRaisesRegex(MobileError, "below the package minimum " + str(mobile.MINIMUM[platform])):
                    self.fetch(platform, too_low, dest)
                self.assertFalse(os.path.lexists(dest))  # refused before anything is staged
                self.fetch(platform, enough, dest)  # control: a supported app minimum
                self.assertEqual((dest / mobile.HEADER).read_bytes(), header())


class ExtractTest(unittest.TestCase):
    """DEST is an atomically switched symlink to immutable, verified version directories."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.dest = Path(self.directory.name) / "NoliMesh"
        self.old = {mobile.HEADER: b"old\n", "lib/libnolimesh.a": b"old library"}
        self.new = {mobile.HEADER: b"new\n", "lib/libnolimesh.a": b"new library"}

    def tearDown(self):
        self.directory.cleanup()

    def test_replacement_failure_leaves_the_previous_package_in_place(self):
        mobile_consumer.extract(self.old, self.dest, "a" * 64)
        real_switch = mobile_consumer.switch

        def failing_switch(link, dest):
            raise OSError("simulated rename failure")
        mobile_consumer.switch = failing_switch
        try:
            with self.assertRaises(OSError):
                mobile_consumer.extract(self.new, self.dest, "b" * 64)
        finally:
            mobile_consumer.switch = real_switch
        self.assertEqual((self.dest / mobile.HEADER).read_bytes(), b"old\n")
        self.assertEqual([p.name for p in self.dest.parent.iterdir() if ".link-" in p.name], [])
        mobile_consumer.extract(self.new, self.dest, "b" * 64)  # control: the retry switches
        self.assertEqual((self.dest / mobile.HEADER).read_bytes(), b"new\n")

    def test_concurrent_readers_never_see_a_missing_or_partial_dest(self):
        mobile_consumer.extract(self.old, self.dest, "a" * 64)
        failures = []
        stop = threading.Event()

        def path_reader():
            # Every open through DEST succeeds and yields one complete version's file.
            reads = 0
            while not stop.is_set() or reads < 100:
                try:
                    data = (self.dest / mobile.HEADER).read_bytes()
                except OSError as error:
                    failures.append(repr(error))
                    return
                if data not in (b"old\n", b"new\n"):
                    failures.append(repr(data))
                reads += 1

        def resolved_reader():
            # Resolving DEST once gives a consistent package across a switch.
            reads = 0
            while not stop.is_set() or reads < 100:
                try:
                    root = Path(os.path.realpath(self.dest))
                    pair = ((root / mobile.HEADER).read_bytes(), (root / "lib/libnolimesh.a").read_bytes())
                except OSError as error:
                    failures.append(repr(error))
                    return
                if pair not in ((b"old\n", b"old library"), (b"new\n", b"new library")):
                    failures.append(repr(pair))
                reads += 1
        threads = [threading.Thread(target=path_reader), threading.Thread(target=resolved_reader)]
        for thread in threads:
            thread.start()
        for round_ in range(400):
            files, digest = (self.new, "b" * 64) if round_ % 2 == 0 else (self.old, "a" * 64)
            mobile_consumer.extract(files, self.dest, digest)
        stop.set()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])

    def test_changed_version_directory_is_not_reused(self):
        version = mobile_consumer.extract(self.old, self.dest, "a" * 64)
        mobile_consumer.extract(self.new, self.dest, "b" * 64)
        (version / mobile.HEADER).write_bytes(b"tampered\n")
        with self.assertRaisesRegex(MobileError, "differs from the verified package"):
            mobile_consumer.extract(self.old, self.dest, "a" * 64)
        self.assertEqual((self.dest / mobile.HEADER).read_bytes(), b"new\n")

    def test_unmanaged_destination_is_refused(self):
        self.dest.mkdir()
        (self.dest / "keep").write_bytes(b"user data")
        with self.assertRaisesRegex(MobileError, "not a managed symlink"):
            mobile_consumer.extract(self.old, self.dest, "a" * 64)
        self.assertEqual((self.dest / "keep").read_bytes(), b"user data")


class PublisherTest(unittest.TestCase):
    def test_publisher_takes_the_abi_from_the_header_and_refuses_dry_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bindings" / "c").mkdir(parents=True)
            (root / "bindings" / "c" / mobile.HEADER).write_bytes(header())
            for platform, spec in mobile.PLATFORMS.items():
                manifest, archive = fixture(platform, tag=None)
                (root / "dist" / platform).mkdir(parents=True)
                (root / "dist" / platform / spec["manifest"]).write_bytes(mobile.json_bytes(manifest))
                (root / "dist" / platform / spec["archive"]).write_bytes(archive)
            files = publish.load_candidates(root, None, COMMIT, mobile.DRY_RUN_VERSION, desktop=False)
            self.assertEqual([name for name, _ in files][-1], "manifest.json")
            combined = mobile.parse_json(files[-1][1], "manifest")
            self.assertEqual(combined["contracts"], {"desktop_ipc": 4, "mesh_wire": 1, "state": 2, "mobile_c_abi": ABI})
            # A dry-run build can never pass as a tagged release.
            with self.assertRaisesRegex(publish.PublishError, "version/tag mismatch"):
                publish.load_candidates(root, "v0.0.0", COMMIT, mobile.DRY_RUN_VERSION, desktop=False)
            # A source header with another ABI refuses packages built for this one.
            (root / "bindings" / "c" / mobile.HEADER).write_bytes(header(ABI + 1))
            with self.assertRaisesRegex(publish.PublishError, "mobile_c_abi"):
                publish.load_candidates(root, None, COMMIT, mobile.DRY_RUN_VERSION, desktop=False)


if __name__ == "__main__":
    unittest.main()
