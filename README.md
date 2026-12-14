# API Latency & Error SLA Monitor

Zero-dependency Python 3 CLI tool that evaluates daily endpoint telemetry (`p95_ms`, `error_rate`) against declarative SLA rules using deterministic rising-edge state machines.

## Quick Start & Execution

Requires **Python 3.9+** (standard library only; zero external packages or sub-dependencies to install).

```bash
# Run SLA evaluation against included sample files
python alerts.py sample_telemetry.csv sample_rules.json

# Run the unit test suite (25 tests covering state machines & edge cases)
python -m unittest -v test_alerts.py
```

## Design & Edge-Case Semantics

- **Calendar-Day Contiguity:** Rows are grouped per endpoint, deduplicated (`last-write-wins` on `(endpoint, date)`), and sorted chronologically. Missing calendar days reset `sla_breach` streaks and clear incomplete trailing windows.
- **Rising-Edge Suppression:** Rules fire only when transitioning from inactive/undefined to active. For `sla_breach`, cooldown expiry mid-outage does not re-fire during the same continuous breach; recovery or a calendar gap must reset the state first.
- **Floating-Point Tolerance:** Strict (`>`) and inclusive (`>=`) checks use `EPSILON = 1e-9` and `math.fsum` to prevent IEEE-754 drift (e.g., `1.1 * 1.15` or `(0.1 + 0.2 + 0.0) / 3`).

## Prompts Used (In Brief)

1. **Initial Architecture & Edge-Case Check:**
   > "I want a zero-dependency Python 3 CLI (`alerts.py`) and `unittest` suite (`test_alerts.py`) that reads daily endpoint telemetry CSV (`date`, `endpoint`, `p95_ms`, `error_rate`) and JSON alert rules. Group rows by endpoint, sort chronologically, and evaluate four rising-edge rules: `sla_breach` (consecutive calendar days above `max_ms` with cooldown), `pct_spike` (trailing window excluding today), `error_budget_burn`, and `p95_volatility` (trailing windows including today). Output alerts sorted by date and rule ID. Let me know if I missed any edge cases around missing dates, duplicates, or floating-point comparisons."
2. **Code Audit & Real-World Hardening:**
   > "Checked `alerts.py` against messy CSV/JSON inputs and spotted a few gaps: `pct_spike` shouldn't suppress `baseline_mean == 0` when `min_baseline_ms` is `0` (just require `today > 0` so flat `0 -> 0` stays silent), CSV/JSON loaders need `utf-8-sig` for Excel BOM headers, and duplicate `rule_id`s or `null` optional fields should be handled cleanly. Patch those and add unit tests for them."

## What the Assistant Got Wrong & What Changed

- **Zero-Baseline Suppression in `pct_spike`:** The initial draft returned `False` whenever `baseline_mean <= 0.0`, overriding explicit `min_baseline_ms: 0` rules. Fixed so `min_baseline_ms` is the sole baseline gate, requiring `today.p95_ms > EPSILON` only when `baseline_mean <= EPSILON`.
- **Input Edge Cases (`utf-8-sig`, Duplicate `rule_id`, `null` Defaults):** Switched file readers from `utf-8` to `utf-8-sig` for BOM-prefixed CSVs, added duplicate `rule_id` rejection in `load_rules`, and guarded against `null` optional rule fields (`cooldown_days`, `min_baseline_ms`).
