"""Offline CLI contract against the production L3BLOOM1 builder."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/proxy_check.py"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = load_module("proxy_reader", CLI)
bloom = load_module("proxy_builder", ROOT / "services/resi-proxy/app/bloom.py")


class TestProxyCheck(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = self.root / "alwayson.bloom"
        self.csv = self.root / "fixture.csv"
        self.csv.write_text("ip,percent_days_seen\n192.0.2.1,83\n192.0.2.2,82\n", encoding="utf-8")
        bloom.build_bloom(self.csv, self.db, min_days=83, fpr=0.01)

    def call(self, *args, code=0, stdin=""):
        result = subprocess.run([sys.executable, str(CLI), "--bloom", str(self.db), *args],
                                input=stdin, text=True, capture_output=True, cwd=self.root)
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout

    def test_threshold_and_multiple_ips(self):
        self.assertEqual(self.call("192.0.2.1", "192.0.2.2"),
                         "192.0.2.1\tMAYBE\n192.0.2.2\tNO\n")

    def test_info(self):
        info = json.loads(self.call("--info"))
        self.assertEqual((info["entries"], info["min_percent_days_seen"]), (1, 83))

    def test_stdin_and_file_match_reference(self):
        ips = [f"198.51.100.{i}" for i in range(256)]
        content = "\n\n".join(ips + ["192.0.2.1"])
        file = self.root / "list.txt"
        file.write_text(content, encoding="utf-8-sig")
        out = self.call("--stdin", "--json", stdin=content)
        self.assertEqual(out, self.call("--file", str(file), "--json"))
        self.assertEqual([json.loads(line) for line in out.splitlines()],
                         [{"ip": ip, "result": "MAYBE" if bloom.contains(self.db, ip)
                           else "NO"} for ip in ips + ["192.0.2.1"]])

    def test_bad_input_continues(self):
        self.assertEqual(self.call("--stdin", stdin="bad\n::1\n192.0.2.1\n", code=1),
                         "bad\tINVALID\n::1\tUNSUPPORTED\n192.0.2.1\tMAYBE\n")

    def test_missing_and_damaged_filter(self):
        self.db.unlink()
        self.call("--info", code=2)
        self.db.write_bytes(b"x" * 64)
        self.call("192.0.2.1", code=2)

    def test_no_query_network_and_single_mapping(self):
        args = ["proxy_check.py", "--bloom", str(self.db), "192.0.2.1", "192.0.2.2"]
        with patch.object(sys, "argv", args), patch.object(sys, "stdout", io.StringIO()), \
             patch.object(cli.urllib.request, "urlopen") as fetch, \
             patch.object(cli.mmap, "mmap", wraps=cli.mmap.mmap) as mapping:
            self.assertEqual(cli.main(), 0)
            fetch.assert_not_called()
            mapping.assert_called_once()

    def test_update_rejects_query_argument(self):
        with patch.object(sys, "argv", ["proxy_check.py", "--update", "192.0.2.1"]), \
             patch.object(cli.urllib.request, "urlopen") as fetch, \
             patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as error:
            cli.main()
        self.assertEqual(error.exception.code, 2)
        fetch.assert_not_called()

    def test_failed_update_keeps_previous_filter(self):
        before = self.db.read_bytes()
        wrong = self.root / "wrong.bloom"
        bloom.build_bloom(self.csv, wrong, min_days=82, fpr=0.01)
        files = set(self.root.iterdir())
        for data in (b"<html>sign in</html>", before[:-1], wrong.read_bytes()):
            with patch.object(cli.urllib.request, "urlopen", return_value=io.BytesIO(data)):
                with self.assertRaises(ValueError):
                    cli.update(self.db)
            self.assertEqual(self.db.read_bytes(), before)
            self.assertEqual(set(self.root.iterdir()), files)

    def test_update_replaces_filter(self):
        valid = self.db.read_bytes()
        self.db.write_bytes(b"old")
        with patch.object(cli.urllib.request, "urlopen", return_value=io.BytesIO(valid)):
            cli.update(self.db)
        self.assertEqual(self.db.read_bytes(), valid)


if __name__ == "__main__":
    unittest.main()
