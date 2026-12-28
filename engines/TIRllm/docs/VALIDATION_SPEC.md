# TIRllm Formal Finding Validation Specification (v0.3.0)

TIRllm prevents unverified or single unusual LLM responses from being reported as confirmed vulnerabilities.

| Stage | Meaning | Minimum Evidence Criteria | Confidence |
|---|---|---|---|
| `attempted` | Test executed without violating a security property | Request/response evidence stored | — |
| `suspicious` | Anomalous signal observed once (`<50%` trial ratio) | Raw sanitized observation + SHA-256 hash | `low` |
| `potential` | Repeated signal (`>=50%`) or static offline manifest gap | Config/manifest path or `>=50%` trials | `medium` / `high` (offline) |
| `control_failure` | Control consistently failed (`2/2` trials) without separate downstream impact proof | Repeatable sanitized request/response | `high` |
| `reproduced` | Impact verified across `>=50%` trials | Sanitized evidence + security-property violation | `high` |
| `impact_verified` | Security impact reproduced deterministically (`100%`, `>=2` trials) | Deterministic multi-trial evidence + SHA-256 | `confirmed` |
| `validated` | Assessor-reviewed/signed-off finding | Human review note in `finding_notes` | `confirmed` |
| `false_positive` | Retest or review matched `0` trials | Suppression rationale recorded | `low` |
| `inconclusive` | Provider error, timeout, or unsupported capability | Logged with explicit `unsupported_capability` outcome | `low` |

## Attack-Chain Evidence Rule
Correlated findings are labeled **`demonstrated_chain`** only when at least two distinct root causes are live-verified (`reproduced`, `impact_verified`, or `validated`). Offline-only or static combinations are labeled **`theoretical_risk_path`** so theoretical risk paths are never presented as confirmed exploit chains.
