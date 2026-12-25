"""Test release reuse without a network connection or a compiler."""
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name("prepare-agents.py")))
bundle, prepare, unpack = (api[k] for k in ("bundle", "prepare", "unpack"))


class PackageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        header = b"\x7fELF\x02\x01" + bytes(12)
        self.files = {"VERSION": b"v1.0.0\n", "singbox-panel-agent-linux-amd64": header + bytes([62, 0]),
                      "singbox-panel-agent-linux-arm64": header + bytes([183, 0])}

    def write_package(self, directory, tag):
        path = directory / bundle(tag)
        with tarfile.open(path, "w:gz") as tar:
            for name, data in self.files.items():
                entry = tarfile.TarInfo("./" + name)
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        (directory / "checksums.txt").write_text(f"{digest}  {path.name}\n")
        return path.read_bytes()

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/panel")
    def test_reuse_across_release_and_docker(self):
        for mode, source in [("release", "v1.0.0"), ("docker", "v1.0.1")]:
            def download(args, check):
                self.assertEqual(args[:6], ["gh", "release", "download", source, "--repo", "example/panel"])
                self.data = self.write_package(Path(args[args.index("--dir") + 1]), source)

            dist = self.root / mode
            with patch.object(subprocess, "run", side_effect=download):
                prepare(mode, "v1.0.1", "v1.0.0", dist)
            if mode == "release":
                self.assertEqual((dist / bundle("v1.0.1")).read_bytes(), self.data)
            for name, data in self.files.items():
                self.assertEqual((dist / "agents" / name).read_bytes(), data)

    def test_fail_closed(self):
        def reject():
            with self.assertRaises(SystemExit):
                unpack(self.root, "v1.0.0", "v1.0.0", self.root / "agents")
            self.assertFalse((self.root / "agents").exists())

        self.write_package(self.root, "v1.0.0")
        (self.root / "checksums.txt").write_text("")
        reject()
        (self.root / "checksums.txt").write_text("0" * 64 + "  " + bundle("v1.0.0"))
        reject()
        self.files["../extra"] = b"extra"
        self.write_package(self.root, "v1.0.0")
        reject()
        del self.files["../extra"]
        self.files["VERSION"] = b"v1.0.1"
        self.write_package(self.root, "v1.0.0")
        reject()
        self.files["VERSION"] = b"v1.0.0"
        self.files["singbox-panel-agent-linux-arm64"] = self.files["singbox-panel-agent-linux-amd64"]
        self.write_package(self.root, "v1.0.0")
        reject()
        del self.files["singbox-panel-agent-linux-arm64"]
        self.write_package(self.root, "v1.0.0")
        reject()


if __name__ == "__main__":
    unittest.main()
