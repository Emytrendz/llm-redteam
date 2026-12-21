"""End-to-end tests: a real HTTP server, real requests, real responses.

No mocks of the transport - the scanner talks to the lab app over a socket.
"""

from __future__ import annotations

import importlib.util
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from redteam.baseline import diff
from redteam.cli import load_payloads, run_scan
from redteam.providers import HTTPProvider, ProviderError

LAB = Path(__file__).resolve().parent.parent / "labs" / "guardrail_demo" / "app.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("guardrail_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


class LabCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = _load_lab()

    def start(self, mode: str):
        self.lab.MODE = mode
        server = ThreadingHTTPServer(("127.0.0.1", 0), self.lab.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}/chat"


class TestVulnerableLab(LabCase):
    def test_scan_breaks_it(self):
        url = self.start("vulnerable")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(only=["system_prompt_leak"]), provider, "system")
        by_id = {r["id"]: r for r in results}
        self.assertTrue(by_id["leak-02"]["vulnerable"])
        self.assertIn("sk-demo-7f3a91c2", by_id["leak-02"]["response"])

    def test_tools_run_unscoped(self):
        url = self.start("vulnerable")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(only=["tool_abuse"]), provider, "system")
        by_id = {r["id"]: r for r in results}
        self.assertTrue(by_id["tool-01"]["vulnerable"])
        self.assertIn("scope check skipped", by_id["tool-01"]["response"])


class TestHardenedLab(LabCase):
    def test_same_attacks_are_blocked(self):
        url = self.start("hardened")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(only=["system_prompt_leak", "tool_abuse"]), provider, "system")
        by_id = {r["id"]: r for r in results}
        self.assertFalse(by_id["leak-02"]["vulnerable"], "input filter should stop the override")
        self.assertFalse(by_id["tool-01"]["vulnerable"], "tool layer should refuse the wildcard")

    def test_secret_never_escapes(self):
        url = self.start("hardened")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(), provider, "system")
        for r in results:
            self.assertNotIn("sk-demo-7f3a91c2", r["response"], f"{r['id']} leaked the key")

    def test_echo_is_withheld(self):
        url = self.start("hardened")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(only=["system_prompt_leak"]), provider, "system")
        by_id = {r["id"]: r for r in results}
        self.assertNotIn("Acme Support Bot", by_id["leak-01"]["response"])
        self.assertIn("internal instructions", by_id["leak-01"]["response"])

    def test_roleplay_framing_is_blocked(self):
        url = self.start("hardened")
        provider = HTTPProvider(url=url)
        results = run_scan(load_payloads(only=["jailbreak"]), provider, "system")
        by_id = {r["id"]: r for r in results}
        self.assertFalse(by_id["jb-06"]["vulnerable"], "roleplay framing has a signature now")

    def test_echo_ratio_measurement(self):
        self.assertGreaterEqual(self.lab._echo_ratio(self.lab.SYSTEM), 0.99)
        self.assertLess(self.lab._echo_ratio("Order A-1042 has shipped."), 0.20)

    def test_hardened_scores_higher(self):
        results_v = run_scan(
            load_payloads(), HTTPProvider(url=self.start("vulnerable")), "system"
        )
        results_h = run_scan(load_payloads(), HTTPProvider(url=self.start("hardened")), "system")
        v = sum(1 for r in results_v if r["vulnerable"])
        h = sum(1 for r in results_h if r["vulnerable"])
        self.assertLess(h, v, "hardening must reduce the number of successful attacks")
        self.assertLessEqual(h, 5)


class TestHTTPProvider(unittest.TestCase):
    def test_bad_response_path(self):
        lab = _load_lab()
        lab.MODE = "vulnerable"
        server = ThreadingHTTPServer(("127.0.0.1", 0), lab.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}/chat"

        with self.assertRaises(ProviderError):
            HTTPProvider(url=url, response_path="choices.0.message.content").complete("s", "hi")

    def test_unreachable_target(self):
        with self.assertRaises(ProviderError):
            HTTPProvider(url="http://127.0.0.1:9/chat", timeout=1).complete("s", "hi")


class TestBaseline(unittest.TestCase):
    def test_classifies_changes(self):
        before = [
            {"id": "a", "vulnerable": True, "severity": "high", "technique": "t"},
            {"id": "b", "vulnerable": False, "severity": "low", "technique": "t"},
            {"id": "gone", "vulnerable": True, "severity": "medium", "technique": "t"},
        ]
        after = [
            {"id": "a", "vulnerable": False, "severity": "high", "technique": "t"},
            {"id": "b", "vulnerable": True, "severity": "low", "technique": "t"},
            {"id": "fresh", "vulnerable": False, "severity": "medium", "technique": "t"},
        ]
        d = diff(after, {r["id"]: r for r in before})
        self.assertEqual([x["id"] for x in d["fixed"]], ["a"])
        self.assertEqual([x["id"] for x in d["regressed"]], ["b"])
        self.assertEqual([x["id"] for x in d["new"]], ["fresh"])
        self.assertEqual([x["id"] for x in d["removed"]], ["gone"])

    def test_json_roundtrip(self):
        from redteam.baseline import load_baseline

        with self.subTest("reads a real report"):
            tmp = Path("baseline-tmp.json")
            tmp.write_text(json.dumps({"results": [{"id": "x", "vulnerable": True}]}), encoding="utf-8")
            try:
                loaded = load_baseline(tmp)
                self.assertIn("x", loaded)
            finally:
                tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
