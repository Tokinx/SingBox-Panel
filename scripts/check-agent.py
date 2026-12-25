"""Compare the Linux Agent build inputs with its original release tag."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def inputs(root):
    result = {}
    fields = "GoFiles,SFiles,SysoFiles,EmbedFiles"
    for arch in ("amd64", "arm64"):
        data = subprocess.check_output([
            "go", "list", "-buildvcs=false", "-deps",
            "-json=Dir,ImportPath,Module," + fields, "./cmd/agent"
        ], cwd=root, env=dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOWORK="off"),
            text=True)
        decoder = json.JSONDecoder()
        for match in re.finditer(r"^\{", data, re.M):
            pkg, _ = decoder.raw_decode(data, match.start())
            mod = pkg.get("Module")
            if not mod:
                continue
            key = arch + "/" + pkg["ImportPath"]
            if not mod.get("Main"):
                dep = mod.get("Replace", mod)
                if not dep.get("Version"):
                    sys.exit("Cannot verify local module replacement: " + key)
                result[key] = (dep["Path"], dep["Version"])
                continue
            for field in fields.split(","):
                for name in pkg.get(field, []):
                    result[key + "/" + name] = hashlib.sha256((Path(pkg["Dir"]) / name).read_bytes()).digest()
    return result


def check(release):
    version = Path("cmd/agent/VERSION").read_text().strip()
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[A-Za-z0-9][A-Za-z0-9.-]*)?", version):
        sys.exit("Invalid cmd/agent/VERSION")
    if f'var version = "{version}"' not in Path("cmd/agent/main.go").read_text():
        sys.exit("Update cmd/agent/main.go to match cmd/agent/VERSION")
    tag = "refs/tags/" + version
    if release == version:
        print("Build new Agent", version)
        return
    if subprocess.run(["git", "show-ref", "--verify", "--quiet", tag]).returncode:
        if release:
            sys.exit("New Agent version must match the release tag")
        print("Unreleased Agent", version)
        return
    subprocess.run(["git", "merge-base", "--is-ancestor", tag, "HEAD"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = subprocess.check_output(["git", "archive", tag, "go.mod", "go.sum", "internal", "cmd"])
        subprocess.run(["tar", "-xf", "-", "-C", tmp], input=archive, check=True)
        if (root / "cmd/agent/VERSION").read_text().strip() != version:
            sys.exit("Tag does not identify the original Agent release")
        before, after = inputs(root), inputs(Path.cwd())
        changes = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        if changes:
            sys.exit("Agent inputs changed. Bump cmd/agent/VERSION and cmd/agent/main.go:\n" + "\n".join(changes))
    print("Reuse Agent", version)


if __name__ == "__main__":
    check(sys.argv[1] if len(sys.argv) > 1 else None)
