#!/usr/bin/env python3
"""Desktop helper checks shared by the builder, publisher and registry smoke:
python3 -m unittest discover -s scripts/release -p '*_test.py'

Fixtures are synthetic Mach-O executables, so each rejection is decided by the
same parser that reads the real helpers."""

import io
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402
import publish  # noqa: E402


def executable(goarch, minimum, filetype=build.MACHO_EXECUTE, platform=build.PLATFORM_MACOS):
    major, minor = (int(part) for part in minimum.split("."))
    command = struct.pack("<IIIIII", 0x32, 24, platform, major << 16 | minor << 8, 27 << 16, 0)
    return struct.pack("<IiiIIIII", 0xFEEDFACF, build.MACHO_CPU[goarch], 3, filetype, 1, len(command), 0, 0) + command


def pe(goarch="amd64", minimum="10.0", system=None, magic=0x20B, subsystem=3, characteristics=0x0022):
    """A synthetic PE image: DOS header, PE signature, COFF and optional header."""
    major, minor = (int(part) for part in minimum.split("."))
    system_major, system_minor = (int(part) for part in (system or minimum).split("."))
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, magic)
    struct.pack_into("<HH", optional, 40, system_major, system_minor)
    struct.pack_into("<HH", optional, 48, major, minor)
    struct.pack_into("<H", optional, 68, subsystem)
    coff = struct.pack("<HHIIIHH", build.PE_MACHINE[goarch], 0, 0, 0, 0, len(optional), characteristics)
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    return bytes(dos) + b"PE\0\0" + coff + bytes(optional)


def candidate(target, data, minimum, name=None):
    name = name or build.executable_name(target)
    files = {name: data, "LICENSE": b"MIT\n", "notices/GO-LICENSE": b"BSD\n",
             "sbom.spdx.json": publish.json_bytes({"spdxVersion": "SPDX-2.3"})}
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for member, body in files.items():
            info = tarfile.TarInfo(member)
            info.size, info.mode = len(body), 0o755 if member == name else 0o644
            archive.addfile(info, io.BytesIO(body))
    manifest = {"target": target, "executable": build.inventory(name, data),
                "sbom": build.inventory("sbom.spdx.json", files["sbom.spdx.json"]),
                "notices": [build.inventory("notices/GO-LICENSE", files["notices/GO-LICENSE"])]}
    if minimum is not None:
        manifest["minimum"] = minimum
    return output.getvalue(), manifest


class MacOSMinimumTest(unittest.TestCase):
    def test_intel_helper_supports_macos_12_and_builds_with_go_1_26(self):
        self.assertEqual(build.MACOS_MINIMUM["darwin-amd64"], "12.0")
        self.assertTrue(build.GO_FLOOR["darwin-amd64"].startswith("go1.26."))

    def test_minimum_is_read_from_the_executable(self):
        self.assertEqual(build.macos_executable_minimum(executable("amd64", "12.0"), "amd64"), "12.0")
        self.assertEqual(build.macos_executable_minimum(executable("arm64", "26.0"), "arm64"), "26.0")

    def test_other_architectures_platforms_and_files_are_not_macos_executables(self):
        self.assertIsNone(build.macos_executable_minimum(executable("arm64", "12.0"), "amd64"))
        self.assertIsNone(build.macos_executable_minimum(executable("amd64", "12.0", platform=2), "amd64"))
        self.assertIsNone(build.macos_executable_minimum(executable("amd64", "12.0", filetype=6), "amd64"))
        self.assertIsNone(build.macos_executable_minimum(b"\x7fELF" + bytes(60), "amd64"))
        self.assertIsNone(build.macos_executable_minimum(executable("amd64", "12.0")[:40], "amd64"))

    def test_publisher_accepts_only_the_declared_minimum(self):
        for target, minimum in build.MACOS_MINIMUM.items():
            goarch = build.TARGETS[target][1]
            publish.validate_archive(*candidate(target, executable(goarch, minimum), minimum))
            # A helper built for the build host's macOS.
            with self.assertRaisesRegex(publish.PublishError, "minimum macOS"):
                publish.validate_archive(*candidate(target, executable(goarch, "26.0"), minimum))
            # An honest binary under a manifest that misstates it.
            with self.assertRaisesRegex(publish.PublishError, "minimum macOS"):
                publish.validate_archive(*candidate(target, executable(goarch, minimum), "11.0"))
            with self.assertRaisesRegex(publish.PublishError, "minimum macOS"):
                publish.validate_archive(*candidate(target, executable(goarch, minimum), None))

    def test_linux_helper_declares_no_minimum(self):
        elf = b"\x7fELF" + bytes(60)
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target):
                publish.validate_archive(*candidate(target, elf, None))
                with self.assertRaisesRegex(publish.PublishError, "Only macOS"):
                    publish.validate_archive(*candidate(target, elf, "12.0"))

    def test_floor_modfile_changes_only_the_go_directive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module = "module example.test/m\n\ngo 1.27.1\n\nrequire tailscale.com v1.102.5\n"
            (root / "go.mod").write_text(module)
            (root / "go.sum").write_bytes(b"tailscale.com v1.102.5 h1:x\n")
            with mock.patch.object(build, "ROOT", root):
                path = build.floor_modfile("darwin-amd64")
                self.assertEqual(path, root / build.FLOOR_MODFILE)
                self.assertEqual(path.read_text(), module.replace("go 1.27.1", "go " + build.GO_FLOOR["darwin-amd64"][2:]))
                self.assertEqual((path.parent / "go.sum").read_bytes(), b"tailscale.com v1.102.5 h1:x\n")
                (root / "go.mod").write_text(module + "go 1.27.1\n")
                with self.assertRaisesRegex(build.ReleaseError, "exactly one go directive"):
                    build.floor_modfile("darwin-amd64")


class WindowsHelperTest(unittest.TestCase):
    def test_windows_helper_is_an_exe_built_on_linux_without_cgo(self):
        for goarch in ("amd64", "arm64"):
            target = "windows-" + goarch
            with self.subTest(target=target):
                self.assertEqual(build.TARGETS[target], ("windows", goarch))
                self.assertEqual(build.CROSS_HOSTS[target], ("linux", "amd64"))
                self.assertEqual(build.executable_name(target), "noli-mesh.exe")
                self.assertEqual(build.WINDOWS_MINIMUM[target], "10.0")
        self.assertEqual(build.executable_name("linux-amd64"), "noli-mesh")
        self.assertEqual(build.TARGETS["linux-arm64"], ("linux", "arm64"))
        self.assertNotIn("linux-arm64", build.CROSS_HOSTS)
        self.assertEqual(build.executable_name("linux-arm64"), "noli-mesh")

    def test_minimum_is_read_from_the_pe_header(self):
        self.assertEqual(build.windows_executable_minimum(pe(), "amd64"), "10.0")
        self.assertEqual(build.windows_executable_minimum(pe(minimum="6.1"), "amd64"), "6.1")
        self.assertEqual(build.windows_executable_minimum(pe(goarch="arm64"), "arm64"), "10.0")

    def test_other_machines_formats_and_kinds_are_not_windows_helpers(self):
        self.assertIsNone(build.windows_executable_minimum(pe(goarch="arm64"), "amd64"))
        self.assertIsNone(build.windows_executable_minimum(pe(goarch="amd64"), "arm64"))
        self.assertIsNone(build.windows_executable_minimum(pe(magic=0x10B), "amd64"), "PE32 is 32-bit")
        self.assertIsNone(build.windows_executable_minimum(pe(subsystem=2), "amd64"), "a GUI executable")
        self.assertIsNone(build.windows_executable_minimum(pe(characteristics=0x2022), "amd64"), "a DLL")
        self.assertIsNone(build.windows_executable_minimum(pe(characteristics=0x0020), "amd64"), "not executable")
        self.assertIsNone(build.windows_executable_minimum(pe(system="6.1"), "amd64"), "disagreeing versions")
        self.assertIsNone(build.windows_executable_minimum(pe()[:150], "amd64"))
        self.assertIsNone(build.windows_executable_minimum(executable("amd64", "12.0"), "amd64"))
        self.assertIsNone(build.windows_executable_minimum(b"\x7fELF" + bytes(200), "amd64"))

    def test_publisher_accepts_only_the_declared_minimum_and_exe_name(self):
        publish.validate_archive(*candidate("windows-amd64", pe(), "10.0"))
        publish.validate_archive(*candidate("windows-arm64", pe(goarch="arm64"), "10.0"))
        with self.assertRaisesRegex(publish.PublishError, "minimum Windows"):
            publish.validate_archive(*candidate("windows-arm64", pe(), "10.0"))
        with self.assertRaisesRegex(publish.PublishError, "minimum Windows"):
            publish.validate_archive(*candidate("windows-amd64", pe(minimum="6.1", system="6.1"), "10.0"))
        with self.assertRaisesRegex(publish.PublishError, "minimum Windows"):
            publish.validate_archive(*candidate("windows-amd64", pe(), "6.1"))
        with self.assertRaisesRegex(publish.PublishError, "minimum Windows"):
            publish.validate_archive(*candidate("windows-amd64", pe(), None))
        with self.assertRaisesRegex(publish.PublishError, "minimum Windows"):
            publish.validate_archive(*candidate("windows-amd64", b"\x7fELF" + bytes(200), "10.0"))
        # Windows runs only .exe files; the Unix name is refused, and vice versa.
        with self.assertRaisesRegex(publish.PublishError, "unexpected paths"):
            publish.validate_archive(*candidate("windows-amd64", pe(), "10.0", name="noli-mesh"))
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(publish.PublishError, "unexpected paths"):
                    publish.validate_archive(*candidate(target, b"\x7fELF" + bytes(60), None, name="noli-mesh.exe"))

    def test_source_abi_reads_a_crlf_checkout(self):
        # The Windows runner's Git has core.autocrlf=true, so the registry smoke
        # reads the source header with CRLF line endings.
        header = (Path(__file__).resolve().parents[2] / "bindings" / "c" / "noli_mesh.h").read_bytes()
        expected = publish.source_abi(Path(__file__).resolve().parents[2])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bindings" / "c").mkdir(parents=True)
            (root / "bindings" / "c" / "noli_mesh.h").write_bytes(header.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
            self.assertEqual(publish.source_abi(root), expected)
            # A packaged header is checked as published, not normalized.
            with self.assertRaisesRegex(publish.mobile.MobileError, "exactly one NOLI_MESH_ABI_VERSION"):
                publish.mobile.header_abi(header.replace(b"\n", b"\r\n"))


class PublisherTargetsTest(unittest.TestCase):
    def test_publisher_and_builder_share_targets(self):
        self.assertIs(publish.TARGETS, build.TARGETS)
        self.assertIn("darwin-amd64", publish.RELEASE_DESCRIPTION)
        self.assertIn("darwin-amd64 12.0", publish.RELEASE_DESCRIPTION)
        self.assertIn("windows-amd64 10.0", publish.RELEASE_DESCRIPTION)
        self.assertIn("windows-arm64 10.0", publish.RELEASE_DESCRIPTION)


if __name__ == "__main__":
    unittest.main()
