# Authorized Sample Assessment Bundle

This directory contains a **100% synthetic, offline, reproducible sample engagement** demonstrating TIRai v1.0.0 end-to-end across **Garak**, **Promptfoo**, and **PyRIT** fixtures:

1. Ingests frozen synthetic outputs (`garak_sample.report.jsonl`, `promptfoo_v3_sample.json`, `pyrit_multiturn_sample.jsonl`).
2. Correlates detections into canonical `tirai.finding/1.0.0` records.
3. Demonstrates all epistemic tiers in one report:
   - **Human Confirmed** (with dual review on a Critical/High finding)
   - **Auto-Verified (Pending Human Review)**
   - **Unverified Engine Detection**
   - **False Positive** (zeroed effective risk, computed baseline preserved)
4. Exports all 5 standardized formats into `output/` (`tir.json`, `html`, `sarif.json`, `csv`, `md`).
5. Verifies zero unredacted canary tokens and intact SHA-256 audit chain.

Re-generate anytime:

```powershell
$env:PYTHONPATH = "src"
python samples\sample_engagement\generate_sample.py
```
