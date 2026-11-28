#!/usr/bin/env python3
"""Reference consumer for the mobile packages: pin, fetch, verify, extract.

  mobile_consumer.py pin VERSION SOURCE_COMMIT MOBILE_C_ABI --platform ios [--platform android]
                         [--from DIR] [--cache DIR] > mesh-core-mobile.lock.json
  mobile_consumer.py fetch LOCK PLATFORM DEST [--from DIR] [--cache DIR] [--offline] [--link-check]
                           [--app-minimum VERSION]

`pin` downloads and fully verifies the named release, then prints a lock that
pins its version, source commit, mobile_c_abi, targets and the SHA-256/size
of each platform manifest and archive. `fetch` accepts nothing that differs
from the lock: a wrong mobile_c_abi, target slice, source, corrupt download,
corrupt cache entry or missing file fails, and nothing falls back to another
version or a source build. `--app-minimum` (the app's iOS deployment target
or Android minSdk) refuses a package whose declared minimum is higher.

DEST is a symlink. Each verified package is written once to DEST's sibling
`.<name>.versions/<archive SHA-256>/` and re-compared before use, and DEST is
then switched to it by atomically exchanging it with a new symlink
(renamex_np RENAME_SWAP on macOS, renameat2 RENAME_EXCHANGE on Linux; plain
rename elsewhere). A concurrent reader sees the old or the new complete
package, never a missing or partial DEST, and a failure leaves DEST unchanged.
(On macOS, a plain rename over a symlink makes concurrent opens through it
fail transiently with EINVAL; the exchange does not.) A build that reads many
files should resolve DEST once (realpath) for a consistent view across a
switch. Older versions stay until removed by hand; never remove the one DEST
points to.

Public GitHub Release downloads need no credentials and follow asset redirects. `--from DIR` reads the same file names from DIR or DIR/<platform>
instead of the registry (an offline mirror, or a branch pipeline's dist/).
`--cache DIR` keeps verified bytes by SHA-256; only verified entries are reused.
`--link-check` (iOS, macOS with Xcode) links a test app against both slices.
"""

import argparse
import ctypes
import errno
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.request

import mobile
from mobile import MobileError, require

REGISTRY = "https://github.com/MelonSmasher/noli-mesh-core/releases/download/v"
VERSION = re.compile('(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?')


def tag_for(version):
    return None if version == mobile.DRY_RUN_VERSION else "v" + version


def check_lock(lock):
    require(lock.get("schema_version") == 1, "Unsupported lock schema")
    version = lock.get("version")
    require(isinstance(version, str) and (VERSION.fullmatch(version) or version == mobile.DRY_RUN_VERSION), "Lock version is invalid")
    require(lock.get("tag") == tag_for(version), "Lock tag does not match its version")
    require(lock.get("registry") == REGISTRY + version, "Lock registry is not the Mesh Core package for its version")
    require(isinstance(lock.get("source_commit"), str) and mobile.SHA.fullmatch(lock["source_commit"]), "Lock source commit is invalid")
    require(type(lock.get("mobile_c_abi")) is int and lock["mobile_c_abi"] > 0, "Lock mobile_c_abi is invalid")
    platforms = lock.get("platforms")
    require(isinstance(platforms, dict) and platforms and set(platforms) <= set(mobile.PLATFORMS), "Lock platforms are invalid")
    for name, pin in platforms.items():
        spec = mobile.PLATFORMS[name]
        require(isinstance(pin, dict) and pin.get("targets") == list(spec["targets"]),
                "Lock " + name + " targets differ from the published slices " + ", ".join(spec["targets"]))
        for key in ("manifest", "archive"):
            record = pin.get(key)
            require(isinstance(record, dict) and record.get("filename") == spec[key]
                    and isinstance(record.get("sha256"), str) and mobile.DIGEST.fullmatch(record["sha256"])
                    and type(record.get("size")) is int and record["size"] > 0, "Lock " + name + " " + key + " pin is invalid")


class Source:
    def __init__(self, registry, mirror=None, cache=None, offline=False):
        self.registry = registry.rstrip("/") + "/"
        self.mirror = Path(mirror) if mirror else None
        self.cache = Path(cache) if cache else None
        self.offline = offline

    def fetch(self, platform, name, record=None):
        """Bytes of `name`; with a pinned `record`, only bytes that match it."""
        if record is not None and self.cache is not None:
            cached = self.cache / record["sha256"]
            if cached.exists():
                data = cached.read_bytes()
                try:
                    mobile.check_record(record, data, name, "Cached " + name)
                except MobileError:
                    raise MobileError("Cache entry for " + name + " is corrupt; delete " + str(cached) + " and fetch again") from None
                return data
        if self.mirror is not None:
            for path in (self.mirror / name, self.mirror / platform / name):
                if path.is_file():
                    data = path.read_bytes()
                    break
            else:
                raise MobileError(name + " is missing from " + str(self.mirror))
        else:
            require(not self.offline, name + " is not in the verified cache and --offline forbids a download")
            data = self.download(name, record["size"] if record else mobile.UNPACKED_LIMIT)
        if record is not None:
            mobile.check_record(record, data, name, "Downloaded " + name)
            if self.cache is not None:
                self.store(record["sha256"], data)
        return data

    def download(self, name, limit):
        request = urllib.request.Request(self.registry + name)
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                data = response.read(limit + 1)
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            raise MobileError(name + " download failed (HTTP " + str(status) + ")") from None
        except (urllib.error.URLError, OSError, ValueError):
            raise MobileError(name + " download failed; details withheld") from None
        require(len(data) <= limit, name + " exceeds its pinned size")
        return data

    def store(self, digest, data):
        self.cache.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.cache, delete=False) as staged:
            staged.write(data)
        os.replace(staged.name, self.cache / digest)


def verify(lock, platform, source):
    """The verified files of one locked platform package."""
    check_lock(lock)
    pin = lock.get("platforms", {}).get(platform)
    require(pin is not None, "Lock does not pin " + platform)
    raw = source.fetch(platform, pin["manifest"]["filename"], pin["manifest"])
    archive = source.fetch(platform, pin["archive"]["filename"], pin["archive"])
    manifest = mobile.parse_json(raw, "Mobile manifest")
    return manifest, mobile.validate(manifest, archive, platform, lock["version"], lock["tag"],
                                     lock["source_commit"], lock["mobile_c_abi"])


def same_tree(directory, files):
    found = {}
    for path in directory.rglob("*"):
        require(not path.is_symlink(), "Extracted package contains a symlink: " + str(path))
        if path.is_file():
            found[path.relative_to(directory).as_posix()] = path.read_bytes()
    return found == files


def extract(files, dest, digest):
    """Points the DEST symlink at an immutable, verified copy of `files` named by `digest`."""
    require(mobile.DIGEST.fullmatch(digest), "Package digest is invalid")
    dest = Path(os.path.abspath(dest))
    require(not dest.exists() or dest.is_symlink(),
            str(dest) + " exists and is not a managed symlink; remove it once, then fetch again")
    versions = dest.parent / ("." + dest.name + ".versions")
    versions.mkdir(parents=True, exist_ok=True)
    # Links retired by an earlier switch; lookups that began before it have finished.
    for retired in versions.glob(".retired-*"):
        retired.unlink()
    version = versions / digest
    if not version.exists():
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=versions))
        try:
            for name, data in files.items():
                path = staging / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            try:
                os.rename(staging, version)
            except OSError:
                require(version.is_dir(), "Unable to publish the verified package directory")
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    # A version directory is written once; never point at one that has changed since.
    require(version.is_dir() and not version.is_symlink() and same_tree(version, files),
            "Extracted copy " + str(version) + " differs from the verified package; delete it and fetch again")
    link = dest.parent / ("." + dest.name + ".link-" + os.urandom(8).hex())
    os.symlink(os.path.relpath(version, dest.parent), link)
    try:
        switched = switch(link, dest)
    except BaseException:
        os.unlink(link)  # never published; DEST is unchanged
        raise
    if switched:
        # `link` now names the previous symlink. On macOS, deleting a symlink while
        # another thread's lookup follows it fails that open with EINVAL, so it is
        # retired here and deleted by the next extract.
        os.rename(link, versions / (".retired-" + os.urandom(8).hex()))
    return version


def switch(link, dest):
    """Makes `dest` the symlink `link`, atomically for concurrent readers. True when
    the old symlink was exchanged into `link` (and still exists there)."""
    if os.path.lexists(dest) and exchange(link, dest):
        return True
    os.replace(link, dest)
    return False


def exchange(first, second):
    """Atomically swaps two existing paths; False if this platform or filesystem has no exchange."""
    libc = ctypes.CDLL(None, use_errno=True)
    first, second = os.fsencode(first), os.fsencode(second)
    if sys.platform == "darwin":
        result = libc.renamex_np(first, second, 0x2)  # RENAME_SWAP
    elif hasattr(libc, "renameat2"):
        result = libc.renameat2(-100, first, -100, second, 0x2)  # AT_FDCWD, RENAME_EXCHANGE
    else:
        return False
    if result == 0:
        return True
    code = ctypes.get_errno()
    if code in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
        return False
    raise OSError(code, os.strerror(code), os.fsdecode(second))


def pin_command(args):
    version = args.version
    require(VERSION.fullmatch(version) or version == mobile.DRY_RUN_VERSION, "Version is invalid")
    source = Source(REGISTRY + version, args.mirror, args.cache)
    lock = {"schema_version": 1, "registry": REGISTRY + version, "version": version, "tag": tag_for(version),
            "source_commit": args.source_commit, "mobile_c_abi": args.mobile_c_abi, "platforms": {}}
    for platform in args.platform:
        spec = mobile.PLATFORMS[platform]
        raw = source.fetch(platform, spec["manifest"])
        manifest = mobile.parse_json(raw, "Mobile manifest")
        archive = manifest.get("archive")
        require(isinstance(archive, dict), "Mobile manifest lacks its archive record")
        lock["platforms"][platform] = {"manifest": mobile.record(spec["manifest"], raw),
                                       "archive": {key: archive.get(key) for key in ("filename", "sha256", "size")},
                                       "targets": list(spec["targets"])}
        verify(lock, platform, source)  # pin only what fully verifies
    sys.stdout.write(mobile.json_bytes(lock).decode())


def fetch_command(args):
    lock = mobile.parse_json(Path(args.lock).read_bytes(), "Lock")
    check_lock(lock)
    source = Source(lock["registry"], args.mirror, args.cache, args.offline)
    manifest, files = verify(lock, args.platform, source)
    if args.app_minimum is not None:
        require(not mobile.below_minimum(args.platform, args.app_minimum, manifest["minimum"]),
                "App minimum " + args.app_minimum + " is below the package minimum " + str(manifest["minimum"])
                + "; raise the app's deployment target or minSdk")
    extract(files, args.dest, lock["platforms"][args.platform]["archive"]["sha256"])
    if args.link_check:
        require(args.platform == "ios", "--link-check applies to the iOS XCFramework")
        with tempfile.TemporaryDirectory() as work:
            for target in mobile.IOS_SLICES:
                size = mobile.link_ios(Path(args.dest) / mobile.XCFRAMEWORK, target, manifest["minimum"], work)
                print("PASS link " + target + ": " + str(size) + " stripped bytes in a test app")
    print("Verified and extracted " + args.platform + " " + lock["version"] + " (mobile_c_abi "
          + str(lock["mobile_c_abi"]) + ", " + ", ".join(mobile.PLATFORMS[args.platform]["targets"]) + ") to " + args.dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    pin = commands.add_parser("pin")
    pin.add_argument("version")
    pin.add_argument("source_commit")
    pin.add_argument("mobile_c_abi", type=int)
    pin.add_argument("--platform", action="append", choices=sorted(mobile.PLATFORMS), required=True)
    fetch = commands.add_parser("fetch")
    fetch.add_argument("lock")
    fetch.add_argument("platform", choices=sorted(mobile.PLATFORMS))
    fetch.add_argument("dest")
    fetch.add_argument("--offline", action="store_true")
    fetch.add_argument("--link-check", action="store_true")
    fetch.add_argument("--app-minimum", help="the app's iOS deployment target or Android minSdk")
    for command in (pin, fetch):
        command.add_argument("--from", dest="mirror")
        command.add_argument("--cache")
    args = parser.parse_args()
    if args.command == "pin":
        pin_command(args)
    else:
        fetch_command(args)


if __name__ == "__main__":
    try:
        main()
    except MobileError as error:
        print("mobile_consumer: " + str(error), file=sys.stderr)
        sys.exit(1)
    except OSError:
        print("mobile_consumer: file access failed", file=sys.stderr)
        sys.exit(1)
