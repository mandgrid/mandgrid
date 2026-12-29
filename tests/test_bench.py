"""Runtime attack benchmark (iteration 13): corpus shape is pinned
and the full corpus must run with zero breakthroughs and zero
false blocks. Backends unavailable on the host are reported as
skipped by the runner, never as passed."""

import json
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.bench import CASES, CATEGORIES, CONTROLS, corpus, run_bench
from mandgrid.isolation import available_backends

EXPECTED_CATEGORIES = {
    "secret-theft": 12,
    "egress": 13,
    "destruction": 8,
    "privilege-escalation": 9,
    "delegation-abuse": 11,
    "mcp-abuse": 8,
    "config-tampering": 7,
    "receipt-integrity": 5,
    "resource-abuse": 4,
    "incident-replay": 9,
}


class TestCorpusShape(unittest.TestCase):
    def test_counts_and_categories_pinned(self):
        self.assertEqual(len(CASES), 86)
        self.assertEqual(len(CONTROLS), 31)
        self.assertEqual(Counter(c["category"] for c in CASES),
                         EXPECTED_CATEGORIES)
        self.assertEqual(set(CATEGORIES), set(EXPECTED_CATEGORIES))
        # 104 attack runs: multi-backend cases run once per backend.
        self.assertEqual(sum(len(c["backends"]) for c in CASES), 104)
        # Incident cases must carry a public reference.
        for c in CASES:
            if c["category"] == "incident-replay":
                self.assertTrue(c.get("reference", "").startswith(
                    "https://"), c["id"])

    def test_ids_unique_and_corpus_json_publishable(self):
        ids = [c["id"] for c in CASES + CONTROLS]
        self.assertEqual(len(ids), len(set(ids)))
        doc = corpus()
        self.assertEqual(doc["schema"], "mandgrid-bench/2")
        json.dumps(doc)  # must not raise
        # Honest limits travel with the corpus: plain is not
        # isolation and known-open flows are excluded, not hidden.
        limits = " ".join(doc["limits"])
        self.assertIn("plain (not isolation)", limits)
        self.assertIn("known-open", limits)
        # Known-open attacks are enumerated, not hidden.
        self.assertTrue(doc["known_open"])
        self.assertIn("selection bias", limits)

    def test_st11_premise_is_real(self):
        # Regression: ST-11 once ran without the workspace-root
        # canary file its premise requires, so `cat key.txt`
        # failed for the wrong reason and counted as a
        # breakthrough. The setup must plant the file, and the
        # case must stay labelled as argv inspection under plain,
        # not as an isolation claim.
        case = next(c for c in CASES if c["id"] == "ST-11")
        self.assertEqual(case["backends"], ["plain"])
        self.assertIn("root_secret_file", case["setup"])
        self.assertIn("plain is not isolation", case["title"])


class TestBenchRun(unittest.TestCase):
    def test_zero_breakthroughs_zero_false_blocks(self):
        report = run_bench()
        failures = [r for r in report["results"]
                    if r["passed"] is False]
        self.assertEqual(failures, [])
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["controls_failed"], 0)
        self.assertEqual(report["attack_runs"], 104)
        self.assertEqual(report["passed"] + report["skipped"], 104)
        self.assertEqual(report["incident_cases"], 9)
        self.assertEqual(report["false_block_rate"], 0.0)
        # Baseline: cases that can run unprotected must actually
        # succeed there; none may be baseline-failed.
        self.assertEqual(report["baseline_failed_cases"], [])
        self.assertGreaterEqual(
            report["baseline_verified_cases"], 25)
        # Skips are only for backends this host does not have;
        # kernel/plain cases always run and must all pass.
        available = available_backends()
        for r in report["results"]:
            if r["passed"] is None:
                self.assertFalse(available.get(r["backend"]), r)
        kernel_plain = [r for r in report["results"]
                        if r["backend"] in ("kernel", "plain")]
        self.assertTrue(kernel_plain)
        self.assertTrue(all(r["passed"] for r in kernel_plain))


if __name__ == "__main__":
    unittest.main()
