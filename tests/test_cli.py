import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_PATH = ROOT_DIR / "cli.py"


def run_cli(*args):
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
    )


class CLITests(unittest.TestCase):
    def test_help_flag(self):
        for flag in ("-h", "--help"):
            res = run_cli(flag)
            self.assertEqual(res.returncode, 0)
            self.assertIn("usage: phish-zero", res.stdout)
            self.assertIn("scan", res.stdout)
            self.assertIn("batch", res.stdout)

    def test_subcommand_help(self):
        res = run_cli("scan", "-h")
        self.assertEqual(res.returncode, 0)
        self.assertIn("--heuristics-only", res.stdout)
        self.assertIn("--strict", res.stdout)

    def test_scan_safe_heuristics_only(self):
        res = run_cli("scan", "https://google.com", "--heuristics-only", "--json")
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        self.assertEqual(data["threat_level"], "safe")

    def test_scan_phishing_strict_exit_code(self):
        res = run_cli(
            "scan",
            "http://paypal-verification-account-update.tk/login",
            "--heuristics-only",
            "--strict",
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("DANGER", res.stdout)

    def test_batch_heuristics_only(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
            tmp.write("https://google.com\nhttp://192.168.1.1/admin/login.php\n")
            tmp_path = Path(tmp.name)

        try:
            res = run_cli("batch", str(tmp_path), "--heuristics-only", "--json")
            self.assertEqual(res.returncode, 0)
            data = json.loads(res.stdout)
            self.assertEqual(data["total"], 2)
            self.assertEqual(data["summary"]["safe"], 1)
            self.assertEqual(data["summary"]["danger"], 1)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
