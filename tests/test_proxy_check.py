"""Public CLI proxy_check.py: exact (L3EXACT1) default + metadata + statuses, legacy
Bloom compat, strict IPv4, integrity, offline --update. Standard library only (builds
the test index by hand), so CI runs it on 3.10/3.13 without numpy.
"""
import gzip
import hashlib
import io
import struct
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "services" / "resi-proxy" / "app"))
import proxy_check as pc  # noqa: E402
import bloom as B         # noqa: E402


def build_exact(entries, reference_at, generated_at=0, has_meta=True):
    """entries: list of (ip_int, percent, days_ago). Returns L3EXACT1 bytes."""
    entries = sorted(entries)
    n = len(entries)
    counts = [0] * 65536
    for v, _, _ in entries:
        counts[v >> 16] += 1
    off = [0] * 65537
    c = 0
    for p in range(65536):
        off[p] = c
        c += counts[p]
    off[65536] = c
    header = pc.EXACT_HEADER.pack(b"L3EXACT1", 1, 1 if has_meta else 0, n, 25, 30, 0,
                                  generated_at, reference_at, b"\0" * 32)
    body = header + struct.pack("<%dI" % 65537, *off) + b"".join(struct.pack("<H", v & 0xFFFF) for v, _, _ in entries)
    if has_meta:
        body += bytes(p for _, p, _ in entries) + bytes(d for _, _, d in entries)
    return body + hashlib.sha256(body).digest()


def ipi(s):
    return struct.unpack("!I", bytes(int(x) for x in s.split(".")))[0]


class TestProxyCheck(unittest.TestCase):
    def setUp(self):
        self.ref = 1_798_000_000
        self.ents = sorted([(ipi("1.2.3.4"), 100, 0), (ipi("1.2.9.9"), 83, 5), (ipi("8.8.8.8"), 96, 1)])

    def _exact(self, tmp, **kw):
        p = tmp / "alwayson.exact"
        p.write_bytes(build_exact(self.ents, self.ref, **kw))
        return p

    def test_exact_match_metadata_and_no(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            idx = pc.load(self._exact(Path(td)))
            r = idx.lookup(ipi("1.2.3.4"), now=self.ref)
            self.assertEqual(r["membership"], "MATCH")
            self.assertEqual(r["percent_days_seen"], 100)
            self.assertEqual(r["observed_days"], 30)
            self.assertEqual(r["last_seen_days_ago"], 0)
            self.assertEqual(idx.lookup(ipi("9.9.9.9"), now=self.ref)["membership"], "NO")

    def test_aging_and_data_status(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            idx = pc.load(self._exact(Path(td)))
            self.assertEqual(idx.lookup(ipi("1.2.9.9"), now=self.ref)["last_seen_days_ago"], 5)
            self.assertEqual(idx.lookup(ipi("1.2.9.9"), now=self.ref + 3 * 86400)["last_seen_days_ago"], 8)
            self.assertEqual(idx.lookup(ipi("1.2.3.4"), now=self.ref)["data_status"], "FRESH")
            self.assertEqual(idx.lookup(ipi("1.2.3.4"), now=self.ref + 5 * 86400)["data_status"], "STALE")

    def test_frequency_bands(self):
        import tempfile
        self.assertEqual(pc.frequency_band(100), "always-on")
        self.assertEqual(pc.frequency_band(83), "always-on")
        self.assertEqual(pc.frequency_band(82), "frequent")
        self.assertEqual(pc.frequency_band(50), "frequent")
        self.assertEqual(pc.frequency_band(49), "occasional")
        self.assertEqual(pc.frequency_band(17), "occasional")
        self.assertEqual(pc.frequency_band(16), "rare")
        ents = sorted([(ipi("1.2.3.4"), 100, 0), (ipi("5.6.7.8"), 60, 2), (ipi("9.9.9.9"), 30, 4)])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "residential.exact"
            p.write_bytes(build_exact(ents, self.ref))
            idx = pc.load(p)
            self.assertEqual(idx.lookup(ipi("1.2.3.4"), now=self.ref)["frequency_band"], "always-on")
            self.assertEqual(idx.lookup(ipi("5.6.7.8"), now=self.ref)["frequency_band"], "frequent")
            self.assertEqual(idx.lookup(ipi("9.9.9.9"), now=self.ref)["frequency_band"], "occasional")

    def test_strict_ipv4(self):
        self.assertEqual(pc.parse_ipv4("127.1"), (None, "INVALID"))
        self.assertEqual(pc.parse_ipv4("0"), (None, "INVALID"))
        self.assertEqual(pc.parse_ipv4("2001:db8::1"), (None, "UNSUPPORTED"))
        self.assertEqual(pc.parse_ipv4("1.2.3.4")[1], "OK")

    def test_integrity_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            raw = bytearray(build_exact(self.ents, self.ref))
            raw[pc.EXACT_HEADER.size + 300] ^= 0xFF          # corrupt body
            p = Path(td) / "c.exact"
            p.write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                pc.load(p)

    def test_bloom_compat(self):
        import tempfile
        m, k = B.params(2, 0.01)
        bits = bytearray(m // 8)
        for ip in ("1.2.3.4", "8.8.8.8"):
            for idx in B.hash_indices(ip, k, m):
                bits[idx >> 3] |= 1 << (idx & 7)
        blob = B.HEADER.pack(B.MAGIC, m, k, 2, 25) + bytes(bits)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "alwayson.bloom"
            p.write_bytes(blob)
            idx = pc.load(p)
            self.assertEqual(idx.lookup(ipi("1.2.3.4"), time.time())["membership"], "MAYBE")
            self.assertEqual(idx.lookup(ipi("9.9.9.9"), time.time())["membership"], "NO")

    def test_update_verifies_and_keeps_old_on_failure(self):
        import tempfile
        good = build_exact(self.ents, self.ref)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "alwayson.exact"
            path.write_bytes(good)                           # existing good copy

            def fake_url(payload):
                def _open(url, timeout=0):
                    return io.BytesIO(payload)
                return _open

            # gzip of a valid index -> replaces
            pc.urllib.request.urlopen = fake_url(gzip.compress(good))
            pc.update(path, "x")
            self.assertEqual(pc.load(path).count, 3)

            # garbage download -> verify fails -> old kept
            pc.urllib.request.urlopen = fake_url(b"not a valid index")
            with self.assertRaises(ValueError):
                pc.update(path, "x")
            self.assertEqual(pc.load(path).count, 3)          # unchanged


if __name__ == "__main__":
    unittest.main()
