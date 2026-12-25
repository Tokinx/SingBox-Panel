"""Prepare native release tarballs or the Docker agentbins build context."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ARCHES = {"amd64": 62, "arm64": 183}


def bundle(tag):
    return f"singbox-panel-agents-{tag}.tar.gz"


def unpack(directory, tag, version, output):
    archive = directory / bundle(tag)
    checksums = (directory / "checksums.txt").read_text().splitlines()
    expected = hashlib.sha256(archive.read_bytes()).hexdigest()
    if [line.split() for line in checksums if line.split()[-1:] == [archive.name]] != [[expected, archive.name]]:
        sys.exit("Missing or invalid Agent SHA256")
    names = ["VERSION"] + ["singbox-panel-agent-linux-" + arch for arch in ARCHES]
    with tarfile.open(archive, "r:gz") as tar:
        files = {}
        for item in tar:
            if item.isdir() and item.name == ".":
                continue
            name = item.name.removeprefix("./")
            if name not in names or name in files or not item.isfile():
                sys.exit("Unexpected Agent package entry: " + item.name)
            files[name] = item
        if set(files) != set(names) or tar.extractfile(files["VERSION"]).read().strip() != version.encode():
            sys.exit("Incomplete Agent package or incorrect VERSION")
        for arch, machine in ARCHES.items():
            header = tar.extractfile(files["singbox-panel-agent-linux-" + arch]).read(20)
            if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
                sys.exit("Wrong Agent binary architecture: " + arch)
        output.mkdir(parents=True)
        for name, item in files.items():
            dest = output / name
            with dest.open("wb") as stream:
                shutil.copyfileobj(tar.extractfile(item), stream)
            dest.chmod(0o644 if name == "VERSION" else 0o755)


def prepare(mode, release, version, dist):
    # A tag image consumes the exact package just published by the native job.
    # Main can also carry a new, as-yet unpublished Agent.
    if mode == "docker" and release:
        source = release
    elif mode == "release" and release == version:
        source = None
    elif mode == "docker" and subprocess.run(
            ["git", "show-ref", "--verify", "--quiet", "refs/tags/" + version]).returncode:
        print("Unpublished Agent, use the Dockerfile source build")
        return
    else:
        source = version

    if source:
        print("Downloading Agent", version, "from", source, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["gh", "release", "download", source, "--repo", os.environ["GITHUB_REPOSITORY"],
                            "--dir", tmp, "-p", "checksums.txt", "-p", bundle(source)], check=True)
            unpack(Path(tmp), source, version, dist / "agents")
            if mode == "release":
                shutil.copyfile(Path(tmp) / bundle(source), dist / bundle(release))
    else:
        subprocess.run(["make", "agents", "DIST=" + str(dist)], check=True)
        subprocess.run(["tar", "-czf", dist / bundle(release), "-C", dist / "agents", "."], check=True)


if __name__ == "__main__":
    mode, ref = sys.argv[1:]
    version = Path("cmd/agent/VERSION").read_text().strip()
    release = ref.removeprefix("refs/tags/") if ref.startswith("refs/tags/") else ""
    if mode not in ("docker", "release") or (not release and ref != "refs/heads/main") or (
            mode == "release" and not release):
        sys.exit("Expected release tag or main Docker build")
    for tag in [version] + ([release] if release else []):
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?", tag):
            sys.exit("Invalid version")
    prepare(mode, release, version, Path("dist"))
