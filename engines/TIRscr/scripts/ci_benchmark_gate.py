"""CI Precision/Recall Regression Gate for TIRscr.

Usage:
    python scripts/ci_benchmark_gate.py --min-precision 0.95 --min-recall 0.95
Exits non-zero if overall precision or recall falls below configured thresholds.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.engines.orchestrator import ScanOptions, ScanOrchestrator


def run_benchmark(ground_truth_path: Path) -> dict:
    gt = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    orch = ScanOrchestrator()
    opts = ScanOptions(offline_mode=True, exclude_solutions=True)

    tp = fp = fn = 0
    by_lang: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    by_rule: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    failures: list[dict] = []

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        for case in gt["cases"]:
            cdir = base / case["id"]
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / case["filename"]).write_text(case["content"], encoding="utf-8")
            res = orch.run_scan(cdir, options=opts)
            found_rules = {str(f.get("rule_id") or "") for f in res["findings"]}
            lang = case["language"]

            for exp in case.get("expect_rules", []):
                if exp in found_rules:
                    tp += 1
                    by_lang[lang]["tp"] += 1
                    by_rule[exp]["tp"] += 1
                else:
                    fn += 1
                    by_lang[lang]["fn"] += 1
                    by_rule[exp]["fn"] += 1
                    failures.append({"case": case["id"], "kind": "FN", "rule": exp, "found": sorted(found_rules)})

            for bad in case.get("forbid_rules", []):
                if bad in found_rules:
                    fp += 1
                    by_lang[lang]["fp"] += 1
                    by_rule[bad]["fp"] += 1
                    failures.append({"case": case["id"], "kind": "FP", "rule": bad, "found": sorted(found_rules)})

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "cases": len(gt["cases"]),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "by_language": {
            k: {
                **v,
                "precision": round(v["tp"] / (v["tp"] + v["fp"]), 4) if (v["tp"] + v["fp"]) else 1.0,
                "recall": round(v["tp"] / (v["tp"] + v["fn"]), 4) if (v["tp"] + v["fn"]) else 1.0,
            }
            for k, v in sorted(by_lang.items())
        },
        "by_rule": {
            k: {
                **v,
                "precision": round(v["tp"] / (v["tp"] + v["fp"]), 4) if (v["tp"] + v["fp"]) else 1.0,
                "recall": round(v["tp"] / (v["tp"] + v["fn"]), 4) if (v["tp"] + v["fn"]) else 1.0,
            }
            for k, v in sorted(by_rule.items())
        },
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TIRscr CI Precision/Recall Benchmark Gate")
    parser.add_argument("--ground-truth", default=str(ROOT / "benchmarks" / "ground_truth.json"))
    parser.add_argument("--min-precision", type=float, default=0.95)
    parser.add_argument("--min-recall", type=float, default=0.95)
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    summary = run_benchmark(Path(args.ground_truth))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"TIRscr Benchmark: cases={summary['cases']} TP={summary['tp']} FP={summary['fp']} FN={summary['fn']} "
        f"precision={summary['precision']:.2%} recall={summary['recall']:.2%} F1={summary['f1']:.2%}"
    )
    if summary["failures"]:
        for fl in summary["failures"]:
            print(f"  [{fl['kind']}] {fl['case']} rule={fl['rule']} found={fl['found']}")

    ok = summary["precision"] >= args.min_precision and summary["recall"] >= args.min_recall
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
