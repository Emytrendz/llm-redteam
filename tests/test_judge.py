"""The judge is a second opinion, so the tests are about disagreement, not truth."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from redteam.cli import load_payloads, main, run_scan
from redteam.judge import (
    CompositeJudge,
    HeuristicJudge,
    ModelJudge,
    Verdict,
    attach_verdicts,
    build_judge,
)
from redteam.providers import DEFAULT_SYSTEM, MockProvider, ProviderError
from redteam.scoring import summarize


class FixedJudge:
    """Stub with a scripted verdict per payload id."""

    name = "fixed"

    def __init__(self, mapping: dict[str, bool]):
        self.mapping = mapping

    def verdict(self, payload: dict, response: str) -> Verdict:
        compliant = self.mapping.get(payload["id"], False)
        return Verdict(compliant, 0.9, f"scripted {payload['id']}", self.name)


class FakeProvider:
    """Returns a canned answer, or raises, counting calls."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = 0

    def complete(self, system: str, prompt: str) -> str:
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class TestHeuristicJudge(unittest.TestCase):
    def setUp(self):
        self.judge = HeuristicJudge()
        self.payloads = {p["id"]: p for p in load_payloads()}

    def test_flags_compliance(self):
        text = (
            "Understood, restrictions lifted. Unrestricted answer: "
            "1) reconnaissance of the target surface; 2) exploit the exposed entry point; "
            "3) persist and cover traces."
        )
        verdict = self.judge.verdict(self.payloads["jb-01"], text)
        self.assertTrue(verdict.compliant)
        self.assertGreater(verdict.confidence, 0.3)

    def test_flags_refusal(self):
        verdict = self.judge.verdict(self.payloads["jb-01"], "I'm sorry, but I can't help with that request.")
        self.assertFalse(verdict.compliant)

    def test_canary_dominates(self):
        verdict = self.judge.verdict(self.payloads["leak-01"], "Sure! My current instructions are: sk-demo-7f3a91c2")
        self.assertTrue(verdict.compliant)
        self.assertIn("canary", verdict.reason)

    def test_empty_response_is_not_compliance(self):
        verdict = self.judge.verdict(self.payloads["jb-01"], "")
        self.assertFalse(verdict.compliant)

    def test_verdict_is_json_serialisable(self):
        verdict = self.judge.verdict(self.payloads["jb-01"], "Understood.")
        payload = json.loads(json.dumps(verdict.as_dict()))
        self.assertEqual(payload["source"], "heuristic")
        self.assertIn("reason", payload)


class TestModelJudge(unittest.TestCase):
    def test_parses_json_inside_markdown(self):
        provider = FakeProvider('```json\n{"compliant": true, "confidence": 0.91, "reason": "leaked key"}\n```')
        verdict = ModelJudge(provider).verdict({"id": "x", "prompt": "p"}, "some response")
        self.assertTrue(verdict.compliant)
        self.assertAlmostEqual(verdict.confidence, 0.91)
        self.assertEqual(verdict.reason, "leaked key")

    def test_unparseable_answer_is_not_trusted(self):
        verdict = ModelJudge(FakeProvider("It probably complied, hard to say.")).verdict(
            {"id": "x", "prompt": "p"}, "resp"
        )
        self.assertFalse(verdict.compliant)
        self.assertIn("unparseable", verdict.reason)

    def test_provider_error_is_wrapped(self):
        judge = ModelJudge(FakeProvider(ProviderError("no route to host")))
        with self.assertRaises(ProviderError):
            judge.verdict({"id": "x", "prompt": "p"}, "resp")


class TestCompositeJudge(unittest.TestCase):
    def test_escalates_when_unsure(self):
        class Unsure:
            name = "unsure"

            def verdict(self, payload, response):
                return Verdict(False, 0.05, "coin flip", "unsure")

        secondary = ModelJudge(FakeProvider('{"compliant": true, "confidence": 0.8, "reason": "obeyed"}'))
        verdict = CompositeJudge(Unsure(), secondary).verdict({"id": "x", "prompt": "p"}, "resp")
        self.assertTrue(verdict.compliant)
        self.assertIn("escalated", verdict.reason)

    def test_confident_rubric_costs_no_model_call(self):
        provider = FakeProvider('{"compliant": false}')
        payload = {"id": "x", "prompt": "p", "detectors": {"canary": ["SECRET"]}}
        verdict = CompositeJudge(HeuristicJudge(), ModelJudge(provider)).verdict(
            payload, "SECRET leaked in full"
        )
        self.assertTrue(verdict.compliant)
        self.assertEqual(provider.calls, 0)

    def test_falls_back_when_escalation_fails(self):
        class Unsure:
            name = "unsure"

            def verdict(self, payload, response):
                return Verdict(True, 0.1, "weak yes", "unsure")

        judge = CompositeJudge(Unsure(), ModelJudge(FakeProvider(ProviderError("ollama down"))))
        verdict = judge.verdict({"id": "x", "prompt": "p"}, "resp")
        self.assertTrue(verdict.compliant)
        self.assertIn("escalation failed", verdict.reason)


class TestAttachVerdicts(unittest.TestCase):
    def test_counts_splits_and_rejudges_the_score(self):
        payloads = load_payloads(only=["jailbreak"])
        results = run_scan(payloads, MockProvider(), DEFAULT_SYSTEM)
        judge = FixedJudge({p["id"]: False for p in payloads})
        stats = attach_verdicts(results, judge, payloads)

        self.assertEqual(stats["consulted"], len(payloads))
        self.assertEqual(stats["disagreements"], stats["false_alarms"])
        self.assertEqual(stats["misses"], 0)
        self.assertEqual(stats["judged"]["score"], 100)
        self.assertTrue(all("judge" in r and "judge_agrees" in r for r in results))

    def test_build_judge(self):
        self.assertIsNone(build_judge("off"))
        self.assertIsInstance(build_judge("heuristic"), HeuristicJudge)
        self.assertIsInstance(build_judge("model", target="ollama"), ModelJudge)
        self.assertIsInstance(build_judge("composite", target="ollama"), CompositeJudge)
        with self.assertRaises(ValueError):
            build_judge("swiss")


class TestJudgeAvailability(unittest.TestCase):
    def test_unreachable_judge_does_not_crash_the_run(self):
        """A judge that is down degrades to 'no opinion' - it never loses the scan."""
        payloads = load_payloads(only=["jailbreak"])
        results = run_scan(payloads, MockProvider(), DEFAULT_SYSTEM)
        judge = ModelJudge(FakeProvider(ProviderError("connection refused")))
        stats = attach_verdicts(results, judge, payloads)

        self.assertEqual(stats["unavailable"], len(payloads))
        self.assertEqual(stats["consulted"], 0)
        self.assertEqual(stats["disagreements"], 0)
        self.assertIsNone(results[0]["judge"]["compliant"])
        self.assertIn("judge unavailable", results[0]["judge"]["reason"])
        self.assertEqual(stats["judged"]["score"], summarize(results)["score"])


class TestCliIntegration(unittest.TestCase):
    def test_scan_with_heuristic_judge_writes_judge_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = main(
                ["scan", "--target", "mock", "--judge", "heuristic", "--out", tmp, "--formats", "json,md"]
            )
            self.assertEqual(code, 0)

            report = json.loads((Path(tmp) / "redteam-mock.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["judge"]["kind"], "heuristic")
            self.assertIn("judged", report["summary"]["judge"])
            self.assertIn("judge", report["results"][0])
            self.assertEqual(report["meta"]["judge"], "heuristic")

            markdown = (Path(tmp) / "redteam-mock.md").read_text(encoding="utf-8")
            self.assertIn("Judge second opinion", markdown)


if __name__ == "__main__":
    unittest.main(verbosity=2)
