"""API Latency & Error SLA Monitor CLI.

Evaluates telemetry CSV data against declarative SLA/anomaly rules in JSON and
prints sorted alert events using deterministic rising-edge state machines.

Design assumptions:
    - Duplicate (date, endpoint) CSV rows: deduplicated with last-write-wins
      semantics (the later row in CSV order replaces earlier rows for the same
      (endpoint, date) pair), preventing double-counting in streaks/windows.
    - Calendar-day contiguity: both consecutive-day streaks (`sla_breach`) and
      trailing windows (`pct_spike`, `error_budget_burn`, `p95_volatility`)
      require contiguous calendar days (`date_i - date_{i-1} == 1 day`). Any
      missing calendar day resets active breach/triggered state and clears the
      active window until a full contiguous window is re-established.
    - `sla_breach` cooldown vs. continuous breach: an alert fires ONLY on the
      exact day the streak hits `consecutive_days` AND cooldown has elapsed
      (`(current_date - last_fired_date).days >= cooldown_days`, if previously
      fired). Entering `streak == consecutive_days` marks the rule as in an
      active breach state even if suppressed by cooldown; therefore, if
      cooldown expires while that single continuous breach is still ongoing
      (`streak > consecutive_days`), it does NOT fire mid-streak. Only after
      recovery (`p95_ms <= max_ms` or a calendar gap) resets the state can a
      new breach streak fire upon reaching `consecutive_days`.
    - Zero-baseline & floating-point tolerance: comparisons use `EPSILON = 1e-9`
      (`>` requires `lhs > rhs + EPSILON`; `>=` requires `lhs + EPSILON >= rhs`).
      In `pct_spike`, `min_baseline_ms` acts as the baseline gate; when
      `min_baseline_ms == 0` and `baseline_mean <= EPSILON`, a non-zero spike
      (`today.p95_ms > EPSILON`) still triggers while flat `0 -> 0` does not.
"""

from __future__ import annotations

import csv
import json
import math
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Callable, Iterable, Optional, Sequence, Union

EPSILON: float = 1e-9
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_NATURAL_TOKEN_RE = re.compile(r"(\d+)")


@dataclass(frozen=True)
class TelemetryRecord:
    """Single day's aggregated telemetry for one API endpoint."""

    date: date
    endpoint: str
    p95_ms: float
    error_rate: float


@dataclass(frozen=True)
class SlaBreachRule:
    """Fires when p95 latency exceeds `max_ms` for `consecutive_days`."""

    rule_id: str
    endpoint: str
    max_ms: float
    consecutive_days: int
    cooldown_days: int = 0


@dataclass(frozen=True)
class PctSpikeRule:
    """Fires when today's p95 spikes relative to trailing baseline mean."""

    rule_id: str
    endpoint: str
    window_days: int
    increase_pct: float
    min_baseline_ms: float = 0.0


@dataclass(frozen=True)
class ErrorBudgetBurnRule:
    """Fires when trailing mean error rate exceeds `max_avg_error_rate`."""

    rule_id: str
    endpoint: str
    window_days: int
    max_avg_error_rate: float


@dataclass(frozen=True)
class P95VolatilityRule:
    """Fires when trailing p95 (max - min) range exceeds `max_range_ms`."""

    rule_id: str
    endpoint: str
    window_days: int
    max_range_ms: float


Rule = Union[
    SlaBreachRule,
    PctSpikeRule,
    ErrorBudgetBurnRule,
    P95VolatilityRule,
]


@dataclass(frozen=True)
class Alert:
    """Fired alert event."""

    date: date
    rule_id: str
    endpoint: str
    summary: str


def _parse_iso_date(raw: str) -> date:
    text = raw.strip()
    if not _ISO_DATE_RE.match(text):
        raise ValueError(f"Invalid ISO-8601 date (expected YYYY-MM-DD): {raw!r}")
    return date.fromisoformat(text)


def _parse_non_negative_float(raw: object, field_name: str) -> float:
    if isinstance(raw, bool):
        raise ValueError(f"Invalid boolean for numeric field {field_name!r}")
    try:
        value = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Field {field_name!r} must be numeric, got {raw!r}") from exc
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"Field {field_name!r} must be finite and >= 0, got {raw!r}")
    return value


def _parse_positive_int(raw: object, field_name: str) -> int:
    if isinstance(raw, bool) or isinstance(raw, float):
        raise ValueError(f"Field {field_name!r} must be an integer, got {raw!r}")
    try:
        value = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Field {field_name!r} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"Field {field_name!r} must be > 0, got {raw!r}")
    return value


def _parse_non_negative_int(raw: object, field_name: str) -> int:
    if isinstance(raw, bool) or isinstance(raw, float):
        raise ValueError(f"Field {field_name!r} must be an integer, got {raw!r}")
    try:
        value = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Field {field_name!r} must be an integer, got {raw!r}") from exc
    if value < 0:
        raise ValueError(f"Field {field_name!r} must be >= 0, got {raw!r}")
    return value


def _format_number(value: float) -> str:
    """Format numeric thresholds concisely without trailing '.0'."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if float(value).is_integer():
        return str(int(value))
    formatted = f"{value:.12f}".rstrip("0").rstrip(".")
    return formatted or "0"


def _natural_sort_key(text: str) -> tuple[tuple[int, Union[int, str]], ...]:
    """Produce a natural sort key supporting numeric and string rule IDs."""
    parts = _NATURAL_TOKEN_RE.split(text)
    key: list[tuple[int, Union[int, str]]] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            key.append((0, int(part)))
        else:
            key.append((1, part))
    return tuple(key)


def load_telemetry(csv_path: str) -> dict[str, list[TelemetryRecord]]:
    """Load telemetry CSV, deduplicate (date, endpoint), and sort per endpoint."""
    deduped: dict[tuple[str, date], TelemetryRecord] = {}

    with open(csv_path, mode="r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return {}

        normalized_fields = [name.strip() for name in reader.fieldnames]
        reader.fieldnames = normalized_fields
        required = {"date", "endpoint", "p95_ms", "error_rate"}
        missing = required - set(normalized_fields)
        if missing:
            raise ValueError(
                f"Telemetry CSV missing required columns: {sorted(missing)}"
            )

        for row in reader:
            raw_date = row.get("date")
            raw_endpoint = row.get("endpoint")
            raw_p95 = row.get("p95_ms")
            raw_error_rate = row.get("error_rate")
            if (
                raw_date is None
                or raw_endpoint is None
                or raw_p95 is None
                or raw_error_rate is None
            ):
                raise ValueError(f"Malformed telemetry row (missing fields): {row!r}")

            parsed_date = _parse_iso_date(raw_date)
            endpoint = raw_endpoint.strip()
            if not endpoint:
                raise ValueError(f"Empty endpoint on date {parsed_date.isoformat()}")
            p95_ms = _parse_non_negative_float(raw_p95, "p95_ms")
            error_rate = _parse_non_negative_float(raw_error_rate, "error_rate")
            # Last-write-wins for duplicate (endpoint, date) rows.
            deduped[(endpoint, parsed_date)] = TelemetryRecord(
                date=parsed_date,
                endpoint=endpoint,
                p95_ms=p95_ms,
                error_rate=error_rate,
            )

    grouped: dict[str, list[TelemetryRecord]] = defaultdict(list)
    for record in deduped.values():
        grouped[record.endpoint].append(record)

    for records in grouped.values():
        records.sort(key=lambda r: r.date)

    return dict(grouped)


def load_rules(json_path: str) -> list[Rule]:
    """Load and validate SLA alert rules from a JSON file."""
    with open(json_path, mode="r", encoding="utf-8-sig") as handle:
        payload = json.load(handle)

    if isinstance(payload, dict):
        if "rules" not in payload or not isinstance(payload["rules"], list):
            raise ValueError("Rules JSON object must contain a 'rules' list")
        raw_rules = payload["rules"]
    elif isinstance(payload, list):
        raw_rules = payload
    else:
        raise ValueError("Rules JSON must be a list or an object with 'rules'")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for idx, raw in enumerate(raw_rules):
        if not isinstance(raw, dict):
            raise ValueError(f"Rule at index {idx} must be a JSON object")

        raw_id = raw.get("rule_id") if "rule_id" in raw else raw.get("id")
        if raw_id is None or not str(raw_id).strip():
            raise ValueError(f"Rule at index {idx} missing or empty 'rule_id'")
        rule_id = str(raw_id).strip()
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule_id {rule_id!r} at index {idx}")
        seen_ids.add(rule_id)

        raw_type = raw.get("type") if "type" in raw else raw.get("rule_type")
        if raw_type is None or not str(raw_type).strip():
            raise ValueError(f"Rule {rule_id!r} missing 'type'")
        rule_type = str(raw_type).strip()

        raw_endpoint = raw.get("endpoint")
        if raw_endpoint is None or not str(raw_endpoint).strip():
            raise ValueError(f"Rule {rule_id!r} missing 'endpoint'")
        endpoint = str(raw_endpoint).strip()

        if rule_type == "sla_breach":
            raw_cooldown = raw.get("cooldown_days")
            rules.append(
                SlaBreachRule(
                    rule_id=rule_id,
                    endpoint=endpoint,
                    max_ms=_parse_non_negative_float(raw["max_ms"], "max_ms"),
                    consecutive_days=_parse_positive_int(
                        raw["consecutive_days"], "consecutive_days"
                    ),
                    cooldown_days=_parse_non_negative_int(
                        0 if raw_cooldown is None else raw_cooldown, "cooldown_days"
                    ),
                )
            )
        elif rule_type == "pct_spike":
            raw_min_base = raw.get("min_baseline_ms")
            rules.append(
                PctSpikeRule(
                    rule_id=rule_id,
                    endpoint=endpoint,
                    window_days=_parse_positive_int(raw["window_days"], "window_days"),
                    increase_pct=_parse_non_negative_float(
                        raw["increase_pct"], "increase_pct"
                    ),
                    min_baseline_ms=_parse_non_negative_float(
                        0.0 if raw_min_base is None else raw_min_base,
                        "min_baseline_ms",
                    ),
                )
            )
        elif rule_type == "error_budget_burn":
            rules.append(
                ErrorBudgetBurnRule(
                    rule_id=rule_id,
                    endpoint=endpoint,
                    window_days=_parse_positive_int(raw["window_days"], "window_days"),
                    max_avg_error_rate=_parse_non_negative_float(
                        raw["max_avg_error_rate"], "max_avg_error_rate"
                    ),
                )
            )
        elif rule_type == "p95_volatility":
            rules.append(
                P95VolatilityRule(
                    rule_id=rule_id,
                    endpoint=endpoint,
                    window_days=_parse_positive_int(raw["window_days"], "window_days"),
                    max_range_ms=_parse_non_negative_float(
                        raw["max_range_ms"], "max_range_ms"
                    ),
                )
            )
        else:
            raise ValueError(f"Unsupported rule type {rule_type!r} for rule {rule_id!r}")

    return rules


def _evaluate_sla_breach(
    rule: SlaBreachRule, records: Sequence[TelemetryRecord]
) -> list[Alert]:
    """Evaluate `sla_breach` state machine over chronologically sorted records."""
    alerts: list[Alert] = []
    streak = 0
    prev_date: Optional[date] = None
    last_fired_date: Optional[date] = None
    summary = (
        f"sla_breach > {_format_number(rule.max_ms)}ms "
        f"({rule.consecutive_days}d)"
    )

    for rec in records:
        if prev_date is not None and (rec.date - prev_date) != timedelta(days=1):
            streak = 0
        prev_date = rec.date

        if rec.p95_ms > rule.max_ms + EPSILON:
            streak += 1
        else:
            streak = 0
            continue

        # Rising edge: fire strictly when streak hits consecutive_days.
        # If suppressed by cooldown on that day, subsequent days of the same
        # continuous breach (streak > consecutive_days) remain suppressed until
        # recovery or a calendar gap resets the streak.
        if streak == rule.consecutive_days:
            cooldown_ok = (
                last_fired_date is None
                or (rec.date - last_fired_date).days >= rule.cooldown_days
            )
            if cooldown_ok:
                alerts.append(
                    Alert(
                        date=rec.date,
                        rule_id=rule.rule_id,
                        endpoint=rule.endpoint,
                        summary=summary,
                    )
                )
                last_fired_date = rec.date

    return alerts


def _evaluate_windowed_rule(
    rule_id: str,
    endpoint: str,
    required_contiguous_days: int,
    summary: str,
    records: Sequence[TelemetryRecord],
    predicate: Callable[[Sequence[TelemetryRecord]], bool],
) -> list[Alert]:
    """Evaluate a rising-edge rule requiring `required_contiguous_days` calendar days."""
    alerts: list[Alert] = []
    window: deque[TelemetryRecord] = deque(maxlen=required_contiguous_days)
    prev_date: Optional[date] = None
    was_triggered = False

    for rec in records:
        if prev_date is not None and (rec.date - prev_date) != timedelta(days=1):
            window.clear()
            was_triggered = False
        prev_date = rec.date
        window.append(rec)

        if len(window) < required_contiguous_days:
            was_triggered = False
            continue

        is_triggered = predicate(list(window))
        if is_triggered and not was_triggered:
            alerts.append(
                Alert(
                    date=rec.date,
                    rule_id=rule_id,
                    endpoint=endpoint,
                    summary=summary,
                )
            )
        was_triggered = is_triggered

    return alerts


def _evaluate_pct_spike(
    rule: PctSpikeRule, records: Sequence[TelemetryRecord]
) -> list[Alert]:
    summary = (
        f"pct_spike >= {_format_number(rule.increase_pct)}% "
        f"({rule.window_days}d)"
    )

    def predicate(window: Sequence[TelemetryRecord]) -> bool:
        baseline = window[:-1]
        today = window[-1]
        baseline_mean = math.fsum(r.p95_ms for r in baseline) / rule.window_days
        if baseline_mean + EPSILON < rule.min_baseline_ms:
            return False
        if baseline_mean <= EPSILON:
            return today.p95_ms > EPSILON
        threshold = baseline_mean * (1.0 + rule.increase_pct / 100.0)
        return today.p95_ms + EPSILON >= threshold

    return _evaluate_windowed_rule(
        rule_id=rule.rule_id,
        endpoint=rule.endpoint,
        required_contiguous_days=rule.window_days + 1,
        summary=summary,
        records=records,
        predicate=predicate,
    )


def _evaluate_error_budget_burn(
    rule: ErrorBudgetBurnRule, records: Sequence[TelemetryRecord]
) -> list[Alert]:
    summary = (
        f"error_budget_burn > {_format_number(rule.max_avg_error_rate)} "
        f"({rule.window_days}d)"
    )

    def predicate(window: Sequence[TelemetryRecord]) -> bool:
        avg_error = math.fsum(r.error_rate for r in window) / rule.window_days
        return avg_error > rule.max_avg_error_rate + EPSILON

    return _evaluate_windowed_rule(
        rule_id=rule.rule_id,
        endpoint=rule.endpoint,
        required_contiguous_days=rule.window_days,
        summary=summary,
        records=records,
        predicate=predicate,
    )


def _evaluate_p95_volatility(
    rule: P95VolatilityRule, records: Sequence[TelemetryRecord]
) -> list[Alert]:
    summary = (
        f"p95_volatility > {_format_number(rule.max_range_ms)}ms "
        f"({rule.window_days}d)"
    )

    def predicate(window: Sequence[TelemetryRecord]) -> bool:
        p95_values = [r.p95_ms for r in window]
        return (max(p95_values) - min(p95_values)) > rule.max_range_ms + EPSILON

    return _evaluate_windowed_rule(
        rule_id=rule.rule_id,
        endpoint=rule.endpoint,
        required_contiguous_days=rule.window_days,
        summary=summary,
        records=records,
        predicate=predicate,
    )


def evaluate_rules(
    telemetry_by_endpoint: dict[str, list[TelemetryRecord]],
    rules: Iterable[Rule],
) -> list[Alert]:
    """Evaluate all rules against grouped telemetry and return sorted alerts."""
    alerts: list[Alert] = []

    for rule in rules:
        records = telemetry_by_endpoint.get(rule.endpoint, [])
        if not records:
            continue

        if isinstance(rule, SlaBreachRule):
            alerts.extend(_evaluate_sla_breach(rule, records))
        elif isinstance(rule, PctSpikeRule):
            alerts.extend(_evaluate_pct_spike(rule, records))
        elif isinstance(rule, ErrorBudgetBurnRule):
            alerts.extend(_evaluate_error_budget_burn(rule, records))
        elif isinstance(rule, P95VolatilityRule):
            alerts.extend(_evaluate_p95_volatility(rule, records))

    alerts.sort(
        key=lambda a: (a.date, _natural_sort_key(a.rule_id), a.endpoint, a.summary)
    )
    return alerts


def format_alerts(alerts: Sequence[Alert]) -> list[str]:
    """Format sorted alerts into aligned CLI output lines."""
    if not alerts:
        return []

    rule_width = max(len(a.rule_id) for a in alerts)
    endpoint_width = max(len(a.endpoint) for a in alerts)

    return [
        (
            f"{a.date.isoformat()}  "
            f"{a.rule_id:<{rule_width}}  "
            f"{a.endpoint:<{endpoint_width}}  "
            f"{a.summary}"
        )
        for a in alerts
    ]


def run(csv_path: str, json_path: str) -> list[str]:
    """Load inputs, evaluate all rules, and return formatted alert lines."""
    telemetry = load_telemetry(csv_path)
    rules = load_rules(json_path)
    alerts = evaluate_rules(telemetry, rules)
    return format_alerts(alerts)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print("Usage: python alerts.py <telemetry.csv> <rules.json>", file=sys.stderr)
        return 2

    csv_path, json_path = args
    try:
        lines = run(csv_path, json_path)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if lines:
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
