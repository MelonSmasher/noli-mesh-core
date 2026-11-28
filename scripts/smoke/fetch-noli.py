#!/usr/bin/env python3
"""Fetch an exact CI qualification input from the public GitHub source archive."""
import io
import json
import shutil
import os
from pathlib import Path
import tarfile
import urllib.request
import urllib.parse

ref = urllib.parse.quote(os.environ.get("NOLI_REF", "main"), safe="")
with urllib.request.urlopen("https://api.github.com/repos/MelonSmasher/noli/commits/" + ref, timeout=60) as response:
    REVISION = json.load(response)["sha"]
if len(REVISION) != 40 or any(c not in "0123456789abcdef" for c in REVISION):
    raise RuntimeError("invalid Noli qualification source commit")
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write("Noli RPC qualification source: `" + REVISION + "`\n")
destination = Path(os.environ["NOLI_SMOKE_SOURCE"])
destination.mkdir(mode=0o700)
request = urllib.request.Request(
    f"https://codeload.github.com/MelonSmasher/noli/tar.gz/{REVISION}",
)
with urllib.request.urlopen(request, timeout=60) as response:
    archive = response.read(64 * 1024 * 1024 + 1)
if len(archive) > 64 * 1024 * 1024:
    raise RuntimeError("qualification source archive exceeds bound")
with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
    members = source.getmembers()
    roots = {m.name.split('/')[0] for m in members}
    if len(roots) != 1:
        raise RuntimeError("unexpected archive layout")
    for member in members:
        components = member.name.rstrip('/').split('/')[1:]
        if not components or not any(components):
            continue
        if any(part in ("..", "") for part in components) or member.name.startswith('/'):
            raise RuntimeError("unsafe source archive path")
        target = destination.joinpath(*components)
        if member.isdir():
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        elif member.isfile():
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.extractfile(member) as incoming, target.open("xb") as outgoing:
                shutil.copyfileobj(incoming, outgoing)
            target.chmod(0o700 if member.mode & 0o111 else 0o600)
        else:
            raise RuntimeError("source archive contains an unsupported link or device")
print(f"Pinned Noli qualification input: {REVISION}")
