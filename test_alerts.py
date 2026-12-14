"""Exhaustive unit tests for alerts.py."""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date, timedelta

import alerts


def _write_csv(path: str, rows: list[dict[str, object]], fieldnames: list[str] | None = None) -> None:
    fields = fieldnames or ["date", "endpoint", "p95_ms", "error_rate"]
    with open(path, mode="w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _write_json(path: str, data: object) -> None:
    with open(path, mode="w", encoding="utf-8") as handle:
        json.dump(data, handle)


def _recs(
    endpoint: str,
    start: date,
    series: list[tuple[float, float]],
) -> list[alerts.TelemetryRecord]:
    return [
        alerts.TelemetryRecord(
            date=start + timedelta(days=i),
            endpoint=endpoint,
            p95_ms=p95,
            error_rate=err,
        )
        for i, (p95, err) in enumerate(series)
    ]


class CliAndIngestionTests(unittest.TestCase):
    """End-to-end CLI formatting, ingestion, sorting, and empty-input tests."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.csv_path = os.path.join(self.tmpdir.name, "telemetry.csv")
        self.rules_path = os.path.join(self.tmpdir.name, "rules.json")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_cli_end_to_end_exact_formatting_and_alignment(self) -> None:
        # Construct telemetry triggering all 4 rule types matching spec examples:
        # 2026-09-03  1  /v1/payments  sla_breach > 300ms (2d)
        # 2026-09-06  2  /v1/orders    pct_spike >= 25% (5d)
        # 2026-09-07  3  /v1/payments  error_budget_burn > 0.015 (7d)
        # 2026-09-09  4  /v1/orders    p95_volatility > 120ms (4d)
        rows = [
            # /v1/payments: 09-01..09-07 (7 days)
            # p95 breaches >300 on 09-02 and 09-03 -> fires rule 1 on 09-03
            # error_rate mean over 09-01..09-07 = 0.016 > 0.015 -> fires rule 3 on 09-07
            {"date": "2026-09-07", "endpoint": "/v1/payments", "p95_ms": 200, "error_rate": 0.052},
            {"date": "2026-09-01", "endpoint": "/v1/payments", "p95_ms": 250, "error_rate": 0.010},
            {"date": "2026-09-03", "endpoint": "/v1/payments", "p95_ms": 320, "error_rate": 0.010},
            {"date": "2026-09-02", "endpoint": "/v1/payments", "p95_ms": 310, "error_rate": 0.010},
            {"date": "2026-09-04", "endpoint": "/v1/payments", "p95_ms": 250, "error_rate": 0.010},
            {"date": "2026-09-05", "endpoint": "/v1/payments", "p95_ms": 250, "error_rate": 0.010},
            {"date": "2026-09-06", "endpoint": "/v1/payments", "p95_ms": 250, "error_rate": 0.010},
            # /v1/orders: 09-01..09-09
            # 09-01..09-05 baseline p95=100; 09-06 p95=145 -> fires rule 2 (>=25%) on 09-06
            # 09-06..09-09 window: [145, 145, 110, 20] -> range=125 > 120 -> fires rule 4 on 09-09
            {"date": "2026-09-01", "endpoint": "/v1/orders", "p95_ms": 100, "error_rate": 0.001},
            {"date": "2026-09-02", "endpoint": "/v1/orders", "p95_ms": 100, "error_rate": 0.001},
            {"date": "2026-09-03", "endpoint": "/v1/orders", "p95_ms": 100, "error_rate": 0.001},
            {"date": "2026-09-04", "endpoint": "/v1/orders", "p95_ms": 100, "error_rate": 0.001},
            {"date": "2026-09-05", "endpoint": "/v1/orders", "p95_ms": 100, "error_rate": 0.001},
            {"date": "2026-09-06", "endpoint": "/v1/orders", "p95_ms": 145, "error_rate": 0.001},
            {"date": "2026-09-07", "endpoint": "/v1/orders", "p95_ms": 145, "error_rate": 0.001},
            {"date": "2026-09-08", "endpoint": "/v1/orders", "p95_ms": 110, "error_rate": 0.001},
            {"date": "2026-09-09", "endpoint": "/v1/orders", "p95_ms": 20, "error_rate": 0.001},
        ]
        rules = [
            {
                "rule_id": 1,
                "type": "sla_breach",
                "endpoint": "/v1/payments",
                "max_ms": 300,
                "consecutive_days": 2,
                "cooldown_days": 5,
            },
            {
                "rule_id": 2,
                "type": "pct_spike",
                "endpoint": "/v1/orders",
                "window_days": 5,
                "increase_pct": 25,
                "min_baseline_ms": 50,
            },
            {
                "rule_id": 3,
                "type": "error_budget_burn",
                "endpoint": "/v1/payments",
                "window_days": 7,
                "max_avg_error_rate": 0.015,
            },
            {
                "rule_id": 4,
                "type": "p95_volatility",
                "endpoint": "/v1/orders",
                "window_days": 4,
                "max_range_ms": 120,
            },
        ]
        _write_csv(self.csv_path, rows)
        _write_json(self.rules_path, rules)

        proc = subprocess.run(
            [sys.executable, "alerts.py", self.csv_path, self.rules_path],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        expected = "\n".join(
            [
                "2026-09-03  1  /v1/payments  sla_breach > 300ms (2d)",
                "2026-09-06  2  /v1/orders    pct_spike >= 25% (5d)",
                "2026-09-07  3  /v1/payments  error_budget_burn > 0.015 (7d)",
                "2026-09-09  4  /v1/orders    p95_volatility > 120ms (4d)",
            ]
        )
        self.assertEqual(proc.stdout.strip("\r\n"), expected)

    def test_empty_csv_and_header_only_csv_print_nothing(self) -> None:
        _write_json(
            self.rules_path,
            [
                {
                    "rule_id": "1",
                    "type": "sla_breach",
                    "endpoint": "/v1/a",
                    "max_ms": 100,
                    "consecutive_days": 1,
                }
            ],
        )

        # 0-byte CSV
        with open(self.csv_path, "w", encoding="utf-8"):
            pass
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = alerts.main([self.csv_path, self.rules_path])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "")

        # Header-only CSV
        _write_csv(self.csv_path, [])
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = alerts.main([self.csv_path, self.rules_path])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "")

    def test_zero_alerts_prints_nothing(self) -> None:
        _write_csv(
            self.csv_path,
            [{"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 50, "error_rate": 0.0}],
        )
        _write_json(
            self.rules_path,
            {
                "rules": [
                    {
                        "rule_id": "1",
                        "type": "sla_breach",
                        "endpoint": "/v1/missing",
                        "max_ms": 100,
                        "consecutive_days": 1,
                    }
                ]
            },
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = alerts.main([self.csv_path, self.rules_path])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "")

    def test_cli_bad_args_returns_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "alerts.py"],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_duplicate_date_endpoint_last_write_wins(self) -> None:
        # Duplicate (2026-09-01, /v1/a): first is 400 (breach), second is 100 (healthy).
        # Must NOT count 2026-09-01 twice nor retain the stale 400.
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 400, "error_rate": 0.0},
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 100, "error_rate": 0.0},
                {"date": "2026-09-02", "endpoint": "/v1/a", "p95_ms": 400, "error_rate": 0.0},
            ],
        )
        _write_json(
            self.rules_path,
            [
                {
                    "rule_id": "1",
                    "type": "sla_breach",
                    "endpoint": "/v1/a",
                    "max_ms": 300,
                    "consecutive_days": 2,
                }
            ],
        )
        self.assertEqual(alerts.run(self.csv_path, self.rules_path), [])

        # Reverse: first is 100, second is 400 on 09-01 -> 09-01 + 09-02 both breach -> fires once on 09-02.
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 100, "error_rate": 0.0},
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 400, "error_rate": 0.0},
                {"date": "2026-09-02", "endpoint": "/v1/a", "p95_ms": 400, "error_rate": 0.0},
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("2026-09-02"))

    def test_out_of_order_csv_and_multi_rule_natural_sorting(self) -> None:
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-03", "endpoint": "/v1/a", "p95_ms": 500, "error_rate": 0.5},
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 100, "error_rate": 0.0},
                {"date": "2026-09-02", "endpoint": "/v1/a", "p95_ms": 500, "error_rate": 0.5},
            ],
        )
        _write_json(
            self.rules_path,
            [
                {"rule_id": "10", "type": "sla_breach", "endpoint": "/v1/a", "max_ms": 200, "consecutive_days": 2},
                {"rule_id": "2", "type": "error_budget_burn", "endpoint": "/v1/a", "window_days": 2, "max_avg_error_rate": 0.2},
                {"rule_id": "1", "type": "p95_volatility", "endpoint": "/v1/a", "window_days": 2, "max_range_ms": 100},
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        # 2026-09-02: rule 1 (volatility [100,500]=400>100) and rule 2 (err [0,0.5]=0.25>0.2)
        # 2026-09-03: rule 10 (sla_breach 09-02,09-03)
        self.assertEqual(
            [line.split()[0:2] for line in lines],
            [
                ["2026-09-02", "1"],
                ["2026-09-02", "2"],
                ["2026-09-03", "10"],
            ],
        )

    def test_validation_errors(self) -> None:
        _write_csv(self.csv_path, [{"date": "2026/09/01", "endpoint": "/v1/a", "p95_ms": 10, "error_rate": 0.0}])
        with self.assertRaises(ValueError):
            alerts.load_telemetry(self.csv_path)

        _write_csv(self.csv_path, [{"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": -1, "error_rate": 0.0}])
        with self.assertRaises(ValueError):
            alerts.load_telemetry(self.csv_path)

        _write_json(self.rules_path, [{"rule_id": "1", "type": "unknown", "endpoint": "/v1/a"}])
        with self.assertRaises(ValueError):
            alerts.load_rules(self.rules_path)

    def test_utf8_bom_csv_and_duplicate_rule_id_rejected(self) -> None:
        # Excel/Windows UTF-8 BOM-prefixed CSV should parse cleanly.
        with open(self.csv_path, mode="w", encoding="utf-8-sig", newline="") as handle:
            handle.write("date,endpoint,p95_ms,error_rate\n")
            handle.write("2026-09-01,/v1/a,350,0.0\n")
        _write_json(
            self.rules_path,
            [
                {
                    "rule_id": "1",
                    "type": "sla_breach",
                    "endpoint": "/v1/a",
                    "max_ms": 300,
                    "consecutive_days": 1,
                }
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        self.assertEqual(lines, ["2026-09-01  1  /v1/a  sla_breach > 300ms (1d)"])

        # Duplicate rule_id in rules.json must raise ValueError.
        _write_json(
            self.rules_path,
            [
                {"rule_id": "1", "type": "sla_breach", "endpoint": "/v1/a", "max_ms": 300, "consecutive_days": 1},
                {"rule_id": "1", "type": "sla_breach", "endpoint": "/v1/b", "max_ms": 300, "consecutive_days": 1},
            ],
        )
        with self.assertRaises(ValueError):
            alerts.load_rules(self.rules_path)

    def test_extra_csv_columns_and_null_optional_rule_fields(self) -> None:
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-01", "endpoint": "/v1/a", "p95_ms": 100, "error_rate": 0.0, "requests": 1200},
                {"date": "2026-09-02", "endpoint": "/v1/a", "p95_ms": 400, "error_rate": 0.0, "requests": 1500},
            ],
            fieldnames=["date", "endpoint", "p95_ms", "error_rate", "requests"],
        )
        _write_json(
            self.rules_path,
            [
                {
                    "rule_id": "1",
                    "type": "sla_breach",
                    "endpoint": "/v1/a",
                    "max_ms": 300,
                    "consecutive_days": 1,
                    "cooldown_days": None,
                },
                {
                    "rule_id": "2",
                    "type": "pct_spike",
                    "endpoint": "/v1/a",
                    "window_days": 1,
                    "increase_pct": 50,
                    "min_baseline_ms": None,
                },
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        self.assertEqual(
            lines,
            [
                "2026-09-02  1  /v1/a  sla_breach > 300ms (1d)",
                "2026-09-02  2  /v1/a  pct_spike >= 50% (1d)",
            ],
        )


class SlaBreachStateMachineTests(unittest.TestCase):
    """Detailed state-machine tests for sla_breach."""

    def test_strict_greater_boundary(self) -> None:
        rule = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=2, cooldown_days=0)
        recs = _recs("/v1/a", date(2026, 9, 1), [(300.0, 0.0), (300.0, 0.0), (300.01, 0.0), (300.01, 0.0)])
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 4)])

    def test_rising_edge_and_recovery_rearm(self) -> None:
        rule = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=2, cooldown_days=0)
        # Days 1-4 above -> fires only on Day 2; Day 5 recovers; Days 6-7 above -> fires on Day 7.
        recs = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (350, 0),  # 09-01 streak 1
                (350, 0),  # 09-02 streak 2 -> FIRE
                (350, 0),  # 09-03 streak 3 -> suppressed
                (350, 0),  # 09-04 streak 4 -> suppressed
                (300, 0),  # 09-05 reset
                (350, 0),  # 09-06 streak 1
                (350, 0),  # 09-07 streak 2 -> FIRE
            ],
        )
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 2), date(2026, 9, 7)])

    def test_cooldown_exact_boundary(self) -> None:
        rule = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=1, cooldown_days=3)
        # Fires on 09-01.
        # Recovers on 09-02.
        # Breaches on 09-03: diff = 2 == cooldown_days - 1 -> SUPPRESSED.
        # Recovers on 09-04 (note: continuous breach on 09-04 is tested separately).
        # Breaches on 09-04 in second test: diff = 3 == cooldown_days -> FIRES!
        recs_suppressed = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (350, 0),  # 09-01 FIRE
                (200, 0),  # 09-02 reset
                (350, 0),  # 09-03 diff=2 < 3 -> suppressed
            ],
        )
        fired = alerts.evaluate_rules({"/v1/a": recs_suppressed}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 1)])

        recs_exact = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (350, 0),  # 09-01 FIRE
                (200, 0),  # 09-02 reset
                (200, 0),  # 09-03 reset
                (350, 0),  # 09-04 diff=3 >= 3 -> FIRE
            ],
        )
        fired_exact = alerts.evaluate_rules({"/v1/a": recs_exact}, [rule])
        self.assertEqual([a.date for a in fired_exact], [date(2026, 9, 1), date(2026, 9, 4)])

    def test_cooldown_expiring_mid_continuous_breach_does_not_refire(self) -> None:
        rule = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=2, cooldown_days=3)
        # Continuous 6-day breach: fires once on 09-02; even when cooldown expires on 09-05,
        # it does NOT re-fire while the same continuous breach is ongoing.
        recs = _recs("/v1/a", date(2026, 9, 1), [(350, 0)] * 6)
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 2)])

        # Also test: streak starts during cooldown (suppressed on 09-03) and continues into 09-04
        # when cooldown expires -> still same breach streak, so no mid-streak fire until recovery.
        rule_1d = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=1, cooldown_days=3)
        recs_mid = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (350, 0),  # 09-01 FIRE
                (200, 0),  # 09-02 reset
                (350, 0),  # 09-03 streak=1, suppressed by cooldown (diff=2)
                (350, 0),  # 09-04 streak=2, ongoing breach
                (200, 0),  # 09-05 reset
                (350, 0),  # 09-06 streak=1, diff=5 >= 3 -> FIRE
            ],
        )
        fired_mid = alerts.evaluate_rules({"/v1/a": recs_mid}, [rule_1d])
        self.assertEqual([a.date for a in fired_mid], [date(2026, 9, 1), date(2026, 9, 6)])

    def test_calendar_gap_breaks_streak_and_resets_breach(self) -> None:
        rule = alerts.SlaBreachRule("1", "/v1/a", max_ms=300.0, consecutive_days=2, cooldown_days=0)
        recs = [
            alerts.TelemetryRecord(date(2026, 9, 1), "/v1/a", 400.0, 0.0),
            # 2026-09-02 missing!
            alerts.TelemetryRecord(date(2026, 9, 3), "/v1/a", 400.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 4), "/v1/a", 400.0, 0.0),
        ]
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        # 09-01 + 09-03 must NOT fire; 09-03 + 09-04 DOES fire on 09-04.
        self.assertEqual([a.date for a in fired], [date(2026, 9, 4)])

    def test_multiple_rules_same_endpoint_independent_state_machines(self) -> None:
        # Two sla_breach rules on /v1/payments with different thresholds and streaks
        # must maintain independent state machines and fire on their respective days.
        warn_rule = alerts.SlaBreachRule(
            "1", "/v1/payments", max_ms=300.0, consecutive_days=2, cooldown_days=4
        )
        crit_rule = alerts.SlaBreachRule(
            "2", "/v1/payments", max_ms=500.0, consecutive_days=2, cooldown_days=2
        )
        recs = _recs(
            "/v1/payments",
            date(2026, 9, 1),
            [
                (350.0, 0.0),  # 09-01: warn=1, crit=0
                (350.0, 0.0),  # 09-02: warn=2 -> FIRE rule 1; crit=0
                (550.0, 0.0),  # 09-03: warn=3 (suppressed); crit=1
                (550.0, 0.0),  # 09-04: warn=4 (suppressed); crit=2 -> FIRE rule 2
                (200.0, 0.0),  # 09-05: both reset
                (550.0, 0.0),  # 09-06: warn=1, crit=1
                (550.0, 0.0),  # 09-07: warn=2 (diff=5>=4 -> FIRE rule 1), crit=2 (diff=3>=2 -> FIRE rule 2)
            ],
        )
        fired = alerts.evaluate_rules({"/v1/payments": recs}, [crit_rule, warn_rule])
        self.assertEqual(
            [(a.date, a.rule_id) for a in fired],
            [
                (date(2026, 9, 2), "1"),
                (date(2026, 9, 4), "2"),
                (date(2026, 9, 7), "1"),
                (date(2026, 9, 7), "2"),
            ],
        )


class WindowedRuleTests(unittest.TestCase):
    """Tests for pct_spike, error_budget_burn, and p95_volatility."""

    def test_pct_spike_incomplete_window_boundary_and_float_epsilon(self) -> None:
        rule = alerts.PctSpikeRule("2", "/v1/a", window_days=3, increase_pct=15.0, min_baseline_ms=1.0)
        # Only 3 days total -> baseline needs 3 prior days + today = 4 days -> never fires.
        recs_short = _recs("/v1/a", date(2026, 9, 1), [(1.1, 0.0), (1.1, 0.0), (5.0, 0.0)])
        self.assertEqual(alerts.evaluate_rules({"/v1/a": recs_short}, [rule]), [])

        # Float precision: 1.1 * (1 + 15/100) == 1.2650000000000001 in IEEE 754.
        # today = 1.265 must still satisfy >= with EPSILON = 1e-9.
        recs_exact = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (1.1, 0.0),
                (1.1, 0.0),
                (1.1, 0.0),
                (1.265, 0.0),  # exact +15% -> FIRE
                (1.4, 0.0),    # rising-edge suppressed (baseline [1.1, 1.1, 1.265]=1.155, 1.4>=1.32825)
                (1.0, 0.0),    # drops below -> re-arm
                (1.1, 0.0),    # baseline [1.265, 1.4, 1.0]=1.221666, 1.1 < threshold
                (1.1, 0.0),    # baseline [1.4, 1.0, 1.1]=1.166666, 1.1 < threshold
                (1.5, 0.0),    # baseline [1.0, 1.1, 1.1]=1.066666, 1.5 >= 1.2266 -> FIRE
            ],
        )
        fired = alerts.evaluate_rules({"/v1/a": recs_exact}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 4), date(2026, 9, 9)])

    def test_pct_spike_min_baseline_and_zero_division_guard(self) -> None:
        rule_guarded = alerts.PctSpikeRule("2", "/v1/a", window_days=2, increase_pct=50.0, min_baseline_ms=10.0)
        # Baseline mean = 5.0 < 10.0 -> blocked even though 100.0 is +1900%.
        recs_low = _recs("/v1/a", date(2026, 9, 1), [(5.0, 0.0), (5.0, 0.0), (100.0, 0.0)])
        self.assertEqual(alerts.evaluate_rules({"/v1/a": recs_low}, [rule_guarded]), [])

        # Baseline mean == min_baseline_ms (10.0) -> allowed and fires at 15.0 (+50%).
        recs_at_min = _recs("/v1/a", date(2026, 9, 1), [(10.0, 0.0), (10.0, 0.0), (15.0, 0.0)])
        fired = alerts.evaluate_rules({"/v1/a": recs_at_min}, [rule_guarded])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 3)])

        # Zero baseline with min_baseline_ms=0.0: flat 0 -> 0 must NOT fire,
        # whereas 0 -> 10.0 DOES fire without division by zero.
        rule_zero = alerts.PctSpikeRule("2", "/v1/a", window_days=2, increase_pct=25.0, min_baseline_ms=0.0)
        recs_flat_zero = _recs("/v1/a", date(2026, 9, 1), [(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)])
        self.assertEqual(alerts.evaluate_rules({"/v1/a": recs_flat_zero}, [rule_zero]), [])

        recs_zero_spike = _recs("/v1/a", date(2026, 9, 1), [(0.0, 0.0), (0.0, 0.0), (10.0, 0.0)])
        fired_zero = alerts.evaluate_rules({"/v1/a": recs_zero_spike}, [rule_zero])
        self.assertEqual([a.date for a in fired_zero], [date(2026, 9, 3)])

    def test_pct_spike_calendar_gap_breaks_window_and_resets_state(self) -> None:
        rule = alerts.PctSpikeRule("2", "/v1/a", window_days=2, increase_pct=25.0, min_baseline_ms=10.0)
        recs = [
            alerts.TelemetryRecord(date(2026, 9, 1), "/v1/a", 100.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 2), "/v1/a", 100.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 3), "/v1/a", 200.0, 0.0),  # FIRE (baseline 100)
            # 2026-09-04 missing -> resets window & triggered state!
            alerts.TelemetryRecord(date(2026, 9, 5), "/v1/a", 100.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 6), "/v1/a", 100.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 7), "/v1/a", 150.0, 0.0),  # FIRE (full new window)
        ]
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 3), date(2026, 9, 7)])

    def test_error_budget_burn_strict_greater_rising_edge_and_gaps(self) -> None:
        rule = alerts.ErrorBudgetBurnRule("3", "/v1/a", window_days=3, max_avg_error_rate=0.1)
        # Incomplete window (2 days) -> no fire.
        # Day 3: (0.1 + 0.2 + 0.0) / 3 == 0.10000000000000002 in IEEE 754, mathematically == 0.1 -> must NOT fire!
        # Day 4: (0.2 + 0.0 + 0.15) / 3 == 0.1166 > 0.1 -> FIRE!
        # Day 5: (0.0 + 0.15 + 0.20) / 3 == 0.1166 > 0.1 -> suppressed (still burning)
        # Day 6: (0.15 + 0.20 + 0.0) / 3 == 0.1166 -> wait, let's drop to 0.0 on Day 5 & 6 to recover.
        recs = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (100, 0.10),  # 09-01 incomplete
                (100, 0.20),  # 09-02 incomplete
                (100, 0.00),  # 09-03 mean = 0.1 (float 0.10000000000000002) -> NO FIRE
                (100, 0.15),  # 09-04 mean = 0.35/3 > 0.1 -> FIRE
                (100, 0.20),  # 09-05 mean = 0.35/3 > 0.1 -> suppressed
                (100, 0.00),  # 09-06 mean = 0.35/3 > 0.1 -> suppressed
                (100, 0.00),  # 09-07 mean = 0.20/3 <= 0.1 -> reset
                (100, 0.40),  # 09-08 mean = 0.40/3 > 0.1 -> FIRE
            ],
        )
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 4), date(2026, 9, 8)])

        # Gap breaks window: 09-01 (0.5), 09-02 (0.5), [gap 09-03], 09-04 (0.5), 09-05 (0.5), 09-06 (0.5)
        recs_gap = [
            alerts.TelemetryRecord(date(2026, 9, 1), "/v1/a", 100.0, 0.5),
            alerts.TelemetryRecord(date(2026, 9, 2), "/v1/a", 100.0, 0.5),
            alerts.TelemetryRecord(date(2026, 9, 4), "/v1/a", 100.0, 0.5),
            alerts.TelemetryRecord(date(2026, 9, 5), "/v1/a", 100.0, 0.5),
            alerts.TelemetryRecord(date(2026, 9, 6), "/v1/a", 100.0, 0.5),
        ]
        fired_gap = alerts.evaluate_rules({"/v1/a": recs_gap}, [rule])
        self.assertEqual([a.date for a in fired_gap], [date(2026, 9, 6)])

    def test_p95_volatility_strict_greater_rising_edge_and_gaps(self) -> None:
        rule = alerts.P95VolatilityRule("4", "/v1/a", window_days=3, max_range_ms=120.1)
        # 120.2 - 0.1 == 120.10000000000001 in IEEE 754, mathematically == 120.1 -> must NOT fire!
        recs = _recs(
            "/v1/a",
            date(2026, 9, 1),
            [
                (0.1, 0.0),    # 09-01 incomplete
                (120.2, 0.0),  # 09-02 incomplete
                (50.0, 0.0),   # 09-03 range = 120.1 -> NO FIRE
                (200.0, 0.0),  # 09-04 [120.2, 50, 200] range = 150 > 120.1 -> FIRE
                (80.0, 0.0),   # 09-05 [50, 200, 80] range = 150 > 120.1 -> suppressed
                (100.0, 0.0),  # 09-06 [200, 80, 100] range = 120 <= 120.1 -> reset
                (230.0, 0.0),  # 09-07 [80, 100, 230] range = 150 > 120.1 -> FIRE
            ],
        )
        fired = alerts.evaluate_rules({"/v1/a": recs}, [rule])
        self.assertEqual([a.date for a in fired], [date(2026, 9, 4), date(2026, 9, 7)])

        # Gap breaks window
        recs_gap = [
            alerts.TelemetryRecord(date(2026, 9, 1), "/v1/a", 10.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 2), "/v1/a", 300.0, 0.0),
            # 09-03 missing
            alerts.TelemetryRecord(date(2026, 9, 4), "/v1/a", 10.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 5), "/v1/a", 10.0, 0.0),
            alerts.TelemetryRecord(date(2026, 9, 6), "/v1/a", 300.0, 0.0),
        ]
        fired_gap = alerts.evaluate_rules({"/v1/a": recs_gap}, [rule])
        self.assertEqual([a.date for a in fired_gap], [date(2026, 9, 6)])


class RealWorldScenarioTests(unittest.TestCase):
    """Realistic multi-endpoint production telemetry and messy CSV scenarios."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.csv_path = os.path.join(self.tmpdir.name, "telemetry.csv")
        self.rules_path = os.path.join(self.tmpdir.name, "rules.json")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_shuffled_multi_endpoint_rows_and_endpoint_isolation(self) -> None:
        # /v1/auth/login suffers severe latency spikes & errors while /v1/catalog
        # stays healthy; rows are shuffled out of date order across endpoints.
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-04", "endpoint": "/v1/auth/login", "p95_ms": 620, "error_rate": 0.08},
                {"date": "2026-09-02", "endpoint": "/v1/catalog", "p95_ms": 45, "error_rate": 0.001},
                {"date": "2026-09-01", "endpoint": "/v1/auth/login", "p95_ms": 90, "error_rate": 0.002},
                {"date": "2026-09-04", "endpoint": "/v1/catalog", "p95_ms": 48, "error_rate": 0.001},
                {"date": "2026-09-03", "endpoint": "/v1/auth/login", "p95_ms": 580, "error_rate": 0.06},
                {"date": "2026-09-01", "endpoint": "/v1/catalog", "p95_ms": 42, "error_rate": 0.001},
                {"date": "2026-09-02", "endpoint": "/v1/auth/login", "p95_ms": 95, "error_rate": 0.002},
                {"date": "2026-09-03", "endpoint": "/v1/catalog", "p95_ms": 44, "error_rate": 0.001},
            ],
        )
        _write_json(
            self.rules_path,
            [
                {"rule_id": "1", "type": "sla_breach", "endpoint": "/v1/auth/login", "max_ms": 300, "consecutive_days": 2},
                {"rule_id": "2", "type": "sla_breach", "endpoint": "/v1/catalog", "max_ms": 100, "consecutive_days": 2},
                {"rule_id": "3", "type": "pct_spike", "endpoint": "/v1/catalog", "window_days": 2, "increase_pct": 25, "min_baseline_ms": 20},
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        self.assertEqual(lines, ["2026-09-04  1  /v1/auth/login  sla_breach > 300ms (2d)"])

    def test_low_traffic_internal_health_noise_filtered_by_min_baseline(self) -> None:
        # /v1/internal/health jumps from 10ms to 25ms (+150%), but baseline_mean=10 < 40ms.
        rule = alerts.PctSpikeRule(
            "1", "/v1/internal/health", window_days=3, increase_pct=50.0, min_baseline_ms=40.0
        )
        recs = _recs(
            "/v1/internal/health",
            date(2026, 9, 1),
            [(10.0, 0.0), (10.0, 0.0), (10.0, 0.0), (25.0, 0.0)],
        )
        self.assertEqual(alerts.evaluate_rules({"/v1/internal/health": recs}, [rule]), [])

    def test_incomplete_initial_windows_seven_day_burn_and_four_day_volatility(self) -> None:
        # Only 3 days of telemetry for /v1/notifications: neither 7d burn nor 4d volatility may fire.
        recs = _recs(
            "/v1/notifications",
            date(2026, 9, 1),
            [(10.0, 0.50), (500.0, 0.50), (20.0, 0.50)],
        )
        rules = [
            alerts.ErrorBudgetBurnRule("1", "/v1/notifications", window_days=7, max_avg_error_rate=0.01),
            alerts.P95VolatilityRule("2", "/v1/notifications", window_days=4, max_range_ms=50.0),
        ]
        self.assertEqual(alerts.evaluate_rules({"/v1/notifications": recs}, rules), [])

    def test_csv_whitespace_around_values_and_empty_rules_list(self) -> None:
        # Messy CSV with spaces after commas (e.g. "2026-09-01, /v1/payments , 350 , 0.004").
        with open(self.csv_path, mode="w", encoding="utf-8", newline="") as handle:
            handle.write("date, endpoint, p95_ms, error_rate\n")
            handle.write("2026-09-01, /v1/payments , 180, 0.004\n")
            handle.write("2026-09-02, /v1/payments, 350 , 0.004\n")
            handle.write("2026-09-03,/v1/payments, 360,0.004\n")

        _write_json(
            self.rules_path,
            [
                {"rule_id": "1", "type": "sla_breach", "endpoint": "/v1/payments", "max_ms": 300, "consecutive_days": 2}
            ],
        )
        self.assertEqual(
            alerts.run(self.csv_path, self.rules_path),
            ["2026-09-03  1  /v1/payments  sla_breach > 300ms (2d)"],
        )

        # Empty rules list [] must produce zero alerts and exit cleanly.
        _write_json(self.rules_path, [])
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = alerts.main([self.csv_path, self.rules_path])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "")

    def test_same_day_multi_endpoint_tie_breaking(self) -> None:
        _write_csv(
            self.csv_path,
            [
                {"date": "2026-09-04", "endpoint": "/v1/search", "p95_ms": 100, "error_rate": 0.001},
                {"date": "2026-09-05", "endpoint": "/v1/search", "p95_ms": 250, "error_rate": 0.001},
                {"date": "2026-09-04", "endpoint": "/v1/checkout", "p95_ms": 100, "error_rate": 0.05},
                {"date": "2026-09-05", "endpoint": "/v1/checkout", "p95_ms": 100, "error_rate": 0.05},
                {"date": "2026-09-04", "endpoint": "/v1/notifications", "p95_ms": 50, "error_rate": 0.001},
                {"date": "2026-09-05", "endpoint": "/v1/notifications", "p95_ms": 300, "error_rate": 0.001},
            ],
        )
        _write_json(
            self.rules_path,
            [
                {"rule_id": "10", "type": "p95_volatility", "endpoint": "/v1/notifications", "window_days": 2, "max_range_ms": 100},
                {"rule_id": "2", "type": "error_budget_burn", "endpoint": "/v1/checkout", "window_days": 2, "max_avg_error_rate": 0.02},
                {"rule_id": "1", "type": "pct_spike", "endpoint": "/v1/search", "window_days": 1, "increase_pct": 50, "min_baseline_ms": 50},
            ],
        )
        lines = alerts.run(self.csv_path, self.rules_path)
        self.assertEqual(
            lines,
            [
                "2026-09-05  1   /v1/search         pct_spike >= 50% (1d)",
                "2026-09-05  2   /v1/checkout       error_budget_burn > 0.02 (2d)",
                "2026-09-05  10  /v1/notifications  p95_volatility > 100ms (2d)",
            ],
        )


if __name__ == "__main__":
    unittest.main()
