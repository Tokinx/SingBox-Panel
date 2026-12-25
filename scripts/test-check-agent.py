"""Exercise the release guard against a small local Go repository."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("check-agent.py")


class AgentGuardTest(unittest.TestCase):
    def test_build_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*args):
                return subprocess.run(args, cwd=root, capture_output=True, text=True)

            def check(tag, expected):
                result = run(sys.executable, str(SCRIPT), tag)
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                return result.stderr

            (root / "cmd/agent").mkdir(parents=True)
            (root / "internal/shared").mkdir(parents=True)
            (root / "go.mod").write_text("module example.org/demo\n\ngo 1.22\n")
            (root / "cmd/agent/VERSION").write_text("v1.0.0\n")
            (root / "go.sum").touch()
            main = root / "cmd/agent/main.go"
            main.write_text('package main\nimport _ "example.org/demo/internal/shared"\nvar version = "v1.0.0"\nfunc main() {}\n')
            shared = root / "internal/shared"
            (shared / "common.go").write_text("package shared\n")
            for args in [("init",), ("add", "."), ("-c", "user.name=Test", "-c", "user.email=test@example.org",
                                                   "commit", "-m", "base"), ("tag", "v1.0.0")]:
                run("git", *args).check_returncode()
            (shared / "new_test.go").write_text("package shared\n")
            check("v1.0.1", True)
            (shared / "new_arm64.go").write_text("package shared\nconst X = 1\n")
            self.assertIn("arm64/example.org/demo/internal/shared/new_arm64.go", check("v1.0.1", False))
            (root / "cmd/agent/VERSION").write_text("v1.0.1\n")
            check("v1.0.1", False)
            main.write_text(main.read_text().replace("v1.0.0", "v1.0.1"))
            check("v1.0.1", True)
            check("v1.0.2", False)


if __name__ == "__main__":
    unittest.main()
