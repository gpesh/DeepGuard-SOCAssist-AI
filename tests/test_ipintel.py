"""AbuseIPDB enrichment tests - MOCK MODE ONLY (no network, no real key)."""
import itertools
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from deepguard import audit, ipintel, mitigation, risk
from deepguard.alerts import parse_alert_bytes
from deepguard.ipintel import AbuseIPDBClient, HTTPResponse, MockTransport

import tests.test_risk as tr

FAKE_KEY = "TESTKEY" + "a1b2c3d4" * 9 + "Z9y8"          # synthetic, not a real key
CLEAN, ABUSIVE, TOR, SUSP, TIMEOUT = "8.8.8.8", "45.155.205.233", "185.220.101.1", "91.240.118.172", "1.2.3.4"


def client(transport=None, cache=None):
    return AbuseIPDBClient(key=FAKE_KEY, transport=transport or MockTransport(), cache_file=cache)


def level(voice, intent_label, rep, ctx=tr.LOW):
    return risk.classify(tr.det(voice), tr.intent(intent_label), ctx, thresholds=tr.CAL, ip_reputation=rep)


class LookupTests(unittest.TestCase):
    def test_clean_ip(self):
        r = client().check(CLEAN)
        self.assertEqual((r.status, r.abuse_confidence_score, r.is_tor, r.country_code, r.total_reports),
                         ("checked", 0, False, "US", 0))
        d = level("human", "benign", r)
        self.assertEqual(d.level, 1)
        self.assertFalse([x for x in d.rules_fired if x.startswith("R-IP")])

    def test_abusive_ip(self):
        r = client().check(ABUSIVE)
        self.assertEqual((r.abuse_confidence_score, r.total_reports, r.usage_type),
                         (100, 2381, "Data Center/Web Hosting/Transit"))
        for (v, i), want in {("human", "benign"): 3, ("human", "suspicious"): 3,
                             ("AI-moderate", "suspicious"): 4, ("AI-strong", "suspicious"): 4}.items():
            d = level(v, i, r)
            self.assertEqual(d.level, want, (v, i, d.reasons))
            self.assertIn("R-IP-HIGH", d.rules_fired)

    def test_tor_exit(self):
        r = client().check(TOR)
        self.assertTrue(r.is_tor)
        self.assertLess(r.abuse_confidence_score, 25)
        d = level("human", "suspicious", r)
        self.assertEqual(d.level, 3)
        self.assertTrue(any("Tor exit" in x for x in d.reasons))

    def test_suspicious_band(self):
        r = client().check(SUSP)
        self.assertEqual(r.abuse_confidence_score, 37)
        d = level("human", "benign", r)
        self.assertEqual((d.level, d.extra_cues), (2, ["IP reputation: suspicious"]))
        self.assertIn("R-IP-SUSP", d.rules_fired)
        self.assertEqual(level("AI-moderate", "suspicious", r).level, 3)      # no change above L1

    def test_timeout_unavailable_never_lowers(self):
        t = MockTransport()
        c = client(t)
        r = c.check(TIMEOUT)
        self.assertEqual((r.status, r.detail), ("unavailable", "lookup timeout"))
        for v, i in itertools.product(risk.VOICE_BANDS, risk.INTENTS):
            base = risk.classify(tr.det(v), tr.intent(i), tr.LOW, thresholds=tr.CAL).level
            d = level(v, i, r)
            self.assertEqual(d.level, base)
            self.assertIn("R-IP-UNAVAILABLE", d.rules_fired)
        c.check(TIMEOUT)
        self.assertEqual(len(t.calls), 2, "failures must not be cached")

    def test_malformed_ip(self):
        t = MockTransport()
        r = client(t).check("203.0.113.300")
        self.assertEqual(r.status, "malformed")
        self.assertEqual(t.calls, [])
        a = parse_alert_bytes(json.dumps({"voip_source_ip": "203.0.113.300"}).encode())
        self.assertIn("voip_source_ip: malformed IP address '203.0.113.300'", a.issues)
        self.assertIsNone(a.fields["voip_source_ip"])

    def test_private_and_reserved_not_checked(self):
        t = MockTransport()
        c = client(t)
        for ip in ("10.0.0.5", "192.168.1.9", "172.16.4.4", "127.0.0.1", "198.51.100.7", "100.64.0.1", "::1"):
            with self.subTest(ip=ip):
                r = c.check(ip)
                self.assertEqual((r.status, r.detail), ("not_checked_private", "not checked: private"))
        self.assertEqual(t.calls, [])
        d = level("human", "benign", c.check("10.0.0.5"))
        self.assertEqual(d.level, 1)
        a = parse_alert_bytes(json.dumps({"voip_source_ip": "10.0.0.5"}).encode())
        self.assertEqual(a.voip_ip_status, "private")

    def test_monotone_never_lowers(self):
        reps = [client().check(ip) for ip in (CLEAN, ABUSIVE, TOR, SUSP, TIMEOUT, "10.0.0.1", "bad")]
        for v, i, ctx in itertools.product(risk.VOICE_BANDS, risk.INTENTS, (tr.LOW, tr.HIGH)):
            base = risk.classify(tr.det(v), tr.intent(i), ctx, thresholds=tr.CAL).level
            for r in reps:
                self.assertGreaterEqual(level(v, i, r, ctx).level, base)

    def test_malformed_response_unavailable(self):
        bad = lambda u, h, t: HTTPResponse(200, b'{"data":{"abuseConfidenceScore":"abc"}}', {})
        self.assertEqual(client(bad).check(CLEAN).status, "unavailable")


class CacheAndRateLimitTests(unittest.TestCase):
    def test_cache_per_ip_and_file(self):
        with tempfile.TemporaryDirectory() as td:
            cf = Path(td) / "c.json"
            t = MockTransport()
            c = client(t, cf)
            c.check(ABUSIVE)
            r2 = c.check(ABUSIVE)
            self.assertTrue(r2.cached)
            self.assertEqual(len(t.calls), 1)
            self.assertEqual(stat.S_IMODE(cf.stat().st_mode), 0o600)
            self.assertNotIn(FAKE_KEY, cf.read_text())
            t2 = MockTransport()
            self.assertTrue(client(t2, cf).check(ABUSIVE).cached)             # persisted across runs
            self.assertEqual(t2.calls, [])

    def test_http_429_blocks_further_calls(self):
        n = []

        def limited(u, h, t):
            n.append(u)
            return HTTPResponse(429, b"{}", {"retry-after": "120"})
        c = client(limited)
        self.assertIn("429", c.check(CLEAN).detail)
        r = c.check(ABUSIVE)
        self.assertEqual(r.status, "unavailable")
        self.assertIn("rate limited", r.detail)
        self.assertEqual(len(n), 1)

    def test_quota_exhausted_header(self):
        n = []

        def last(u, h, t):
            n.append(u)
            return HTTPResponse(200, json.dumps({"data": {"abuseConfidenceScore": 5, "isTor": False,
                                                          "totalReports": 1}}).encode(),
                                {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "600"})
        c = client(last)
        self.assertEqual(c.check(CLEAN).status, "checked")
        self.assertEqual(c.check(ABUSIVE).status, "unavailable")
        self.assertEqual(len(n), 1)

    def test_request_shape(self):
        seen = {}

        def cap(u, h, t):
            seen.update(url=u, headers=h, timeout=t)
            return MockTransport()(u, h, t)
        client(cap).check(CLEAN)
        self.assertIn("maxAgeInDays=90", seen["url"])
        self.assertTrue(seen["url"].startswith("https://api.abuseipdb.com/api/v2/check?"))
        self.assertNotIn(FAKE_KEY, seen["url"])                              # key only in header
        self.assertEqual((seen["headers"]["Key"], seen["timeout"]), (FAKE_KEY, 5.0))


class KeyHandlingTests(unittest.TestCase):
    def test_install_load_and_hint(self):
        with tempfile.TemporaryDirectory() as td:
            src, dst = Path(td) / "up.key", Path(td) / "sec" / "abuseipdb.key"
            src.write_text(FAKE_KEY + "\n")
            self.assertEqual(ipintel.install_key(src, dst), "…Z9y8")
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(dst.parent.stat().st_mode), 0o700)
            self.assertEqual(ipintel.load_key(dst), FAKE_KEY)
            os.chmod(dst, 0o644)
            with self.assertRaises(ipintel.KeyError_):
                ipintel.load_key(dst)
            src.write_text("not a key!")
            with self.assertRaises(ipintel.KeyError_):
                ipintel.install_key(src, dst)
            with self.assertRaises(ipintel.KeyError_):
                ipintel.install_key(Path(td) / "missing.key", dst)

    def test_key_never_exposed(self):
        c = client()
        self.assertNotIn(FAKE_KEY, repr(c))
        self.assertNotIn(FAKE_KEY, json.dumps(c.check(ABUSIVE).to_dict()))

        def leaky(u, h, t):
            raise ValueError(f"boom {h['Key']}")
        r = client(leaky).check(CLEAN)
        self.assertNotIn(FAKE_KEY, json.dumps(r.to_dict()))

    def test_no_key_unavailable(self):
        r = AbuseIPDBClient(key=None, transport=MockTransport()).check(ABUSIVE)
        self.assertEqual((r.status, r.detail), ("unavailable", "AbuseIPDB key not installed"))


class MitigationTargetTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.log = Path(self.td.name) / "a.jsonl"
        self.case = {"case_id": "DG-00000000", "clip_id": "DG-00000000", "risk_level": 3, "ticket_id": "T-1",
                     "claimed_employee": "Fixture Person", "source_ip": "203.0.113.9", "ip_class": "documentation"}

    def tearDown(self):
        self.td.cleanup()

    def _blk(self, **kw):
        props, skipped = mitigation.propose({**self.case, **kw}, self.log)
        return [p["target"] for p in props if p["action_type"] == "BLOCK_IP"], skipped

    def test_voip_preferred(self):
        t, _ = self._blk(voip_source_ip=ABUSIVE, voip_ip_class="global")
        self.assertEqual(t, [f"{ABUSIVE}/32 (24 h) [voip_source_ip]"])

    def test_voip_private_skipped(self):
        t, sk = self._blk(voip_source_ip="10.0.0.5", voip_ip_class="internal")
        self.assertEqual(t, [])
        self.assertTrue(any("voip_source_ip 10.0.0.5" in s for s in sk))

    def test_fallback_to_source_ip(self):
        t, _ = self._blk(voip_source_ip=None)
        self.assertEqual(t, ["203.0.113.9/32 (24 h) [source_ip]"])


class EndToEndMockTest(unittest.TestCase):
    """dg run with a context CSV carrying voip_source_ip (mock AbuseIPDB, synthetic clips only)."""
    def test_cli_csv_enrichment(self):
        real = Path("/workspace/audit/audit_log.jsonl").read_bytes()
        audio = Path("/workspace/phase1_test")
        with tempfile.TemporaryDirectory() as td:
            csvp = Path(td) / "ctx.csv"
            csvp.write_text("clip_id,filename,request_type,claimed_role,privileged_request,voip_source_ip\n"
                            f"DG-731EC7D8,DG-731EC7D8.wav,password reset,employee,no,{ABUSIVE}\n"
                            "DG-48AFCB41,DG-48AFCB41.wav,MFA reset,employee,yes,10.0.0.999\n")
            env = {**os.environ, "PYTHONPATH": "/opt/deepguard", "DEEPGUARD_AUDIT_LOG": f"{td}/a.jsonl",
                   "DEEPGUARD_STATE_DIR": f"{td}/s", "DEEPGUARD_DASHBOARD": f"{td}/d.html",
                   "DEEPGUARD_ABUSEIPDB_MOCK": "1"}
            out = {}
            for clip in ("DG-731EC7D8", "DG-48AFCB41"):
                p = subprocess.run([sys.executable, "/opt/deepguard/scripts/dg.py", "run", "--audio",
                                    str(audio / f"{clip}.wav"), "--context-csv", str(csvp)],
                                   env=env, capture_output=True, text=True, timeout=240)
                self.assertEqual(p.returncode, 0, p.stderr[-600:])
                out[clip] = p.stdout
            a = out["DG-731EC7D8"]
            self.assertIn("L4 CRITICAL", a)                                   # AI-moderate L3 + abusive IP
            self.assertIn("R-IP-HIGH", a)
            self.assertIn("score=100", a)
            self.assertIn(f"BLOCK_IP     {ABUSIVE}/32 (24 h) [voip_source_ip]", a)
            b = out["DG-48AFCB41"]
            self.assertIn("voip_source_ip: malformed IP address '10.0.0.999'", b)
            self.assertIn("L3 HIGH", b)
            self.assertTrue(audit.verify(Path(td) / "a.jsonl")[0])
            blob = "".join(p.read_text(errors="ignore") for p in Path(td).rglob("*") if p.is_file())
            self.assertNotIn("MOCK" + "0" * 32, blob + "".join(out.values()))
        self.assertEqual(Path("/workspace/audit/audit_log.jsonl").read_bytes(), real)


if __name__ == "__main__":
    unittest.main()
