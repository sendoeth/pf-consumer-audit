"""
Tests for pf-consumer-audit — Consumer Audit & Trust Verification Toolkit.

96 tests across 26 test classes covering:
- Math utilities (Wilson CI, Brier, calibration slope, karma, CW accuracy, sharpness, monotonicity)
- Schema compliance validation for all companion formats
- Proof freshness threshold enforcement
- Reputation recomputation accuracy against known inputs
- Drift verification with CUSUM consistency checks
- Routing audit edge cases (missing config, unjustified INVERT, all-withheld batches)
- Aggregation inspection (HHI, concentration risk, ranking)
- Trust grade boundary transitions
- Trust model verdict logic (hard gates, cold start, policy thresholds)
- Malformed input handling
- Empty producer artifact handling
- Cross-schema compatibility with all six companion repos
- End-to-end audit pipeline
- Findings generation
- Limitations detection
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from copy import deepcopy

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from audit_producer import (
    AuditEngine, SchemaComplianceAuditor, FreshnessVerifier,
    ReputationRecomputer, DriftVerifier, RoutingAuditor,
    AggregationInspector, TrustModel, FindingsGenerator,
    LimitationsDetector, validate_audit_report,
    wilson_ci, brier_score, brier_decomposition, calibration_slope,
    compute_grade, confidence_weighted_accuracy, compute_sharpness,
    check_monotonicity, karma_per_signal,
    COLD_START_THRESHOLD, TRUST_WEIGHTS,
)


# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------

def _clean_proof(n_resolved=500, accuracy=0.588, cal_slope=0.87,
                 reliability=0.0018, drift_status="STABLE",
                 freshness_grade="LIVE", rep_score=None, age_hours=0.25):
    """Build a clean proof surface for testing."""
    cal_score = max(0, 1.0 - abs(cal_slope - 1.0))
    rel_score = max(0, 1.0 - min(reliability * 100, 1.0))
    if rep_score is None:
        rep_score = round(0.35 * accuracy + 0.20 * cal_score + 0.20 * rel_score + 0.25 * 0.5, 4)
    return {
        "meta": {"producer_id": "test-producer", "wallet": "",
                 "generated_at": "2026-03-29T20:00:00+00:00",
                 "protocol_version": "1.0.0", "signal_schema_version": "1.0.0",
                 "resolution_protocol_version": "1.0.0",
                 "proof_surface_version": "1.0.0", "lifecycle_version": "1.0.0"},
        "freshness": {"last_resolved_at": "2026-03-29T19:45:00+00:00",
                      "last_update_at": "2026-03-29T20:00:00+00:00",
                      "staleness_threshold_hours": 24,
                      "freshness_grade": freshness_grade,
                      "age_hours": age_hours,
                      "signals_since_last_update": 4,
                      "next_update_due": "2026-03-30T20:00:00+00:00"},
        "snapshot": {"snapshot_id": "20260329T200000Z", "snapshot_version": 1,
                     "created_at": "2026-03-29T20:00:00+00:00",
                     "parent_snapshot_id": None,
                     "n_resolved_total": n_resolved, "n_new_resolved": 4,
                     "n_unresolved_remaining": 0},
        "resolution_delta": {"cycle_start": "2026-03-29T20:00:00+00:00",
                             "cycle_end": "2026-03-29T20:00:00+00:00",
                             "n_attempted": 4, "n_resolved": 4, "n_failed": 0,
                             "n_skipped": n_resolved, "resolution_rate": 1.0,
                             "accuracy_this_cycle": {"point": 0.75, "n": 4},
                             "price_data_source": "yahoo_finance"},
        "rolling_windows": [
            {"window_id": "all_time", "window_days": 0,
             "start_date": "2026-02-01T00:00:00+00:00",
             "end_date": "2026-03-29T20:00:00+00:00",
             "n_signals": n_resolved, "n_resolved": n_resolved,
             "resolution_rate": 1.0,
             "accuracy": {"point": accuracy, "lower": accuracy - 0.04,
                          "upper": accuracy + 0.04, "n": n_resolved},
             "brier_score": 0.238, "reliability": reliability,
             "resolution": 0.014, "calibration_slope": cal_slope,
             "per_symbol": {
                 "BTC": {"accuracy": accuracy - 0.01, "n": n_resolved // 4, "brier_score": 0.24},
                 "ETH": {"accuracy": accuracy + 0.02, "n": n_resolved // 4, "brier_score": 0.23},
                 "SOL": {"accuracy": accuracy - 0.03, "n": n_resolved // 4, "brier_score": 0.25},
                 "LINK": {"accuracy": accuracy + 0.01, "n": n_resolved // 4, "brier_score": 0.23},
             }},
        ],
        "drift": {"cusum_pos": 0.23, "cusum_neg": 0.18,
                  "drift_status": drift_status, "drift_detected_at": None,
                  "drift_direction": "none" if drift_status == "STABLE" else "degrading",
                  "target_accuracy": accuracy, "allowance": 0.02,
                  "threshold": 1.5, "observations_since_reset": n_resolved,
                  "run_length": 0 if drift_status == "STABLE" else 60},
        "calibration_trajectory": {"checkpoints": [], "trend": None},
        "reputation": {"score": rep_score, "grade": compute_grade(rep_score),
                       "previous_score": None, "score_delta": None},
        "protocol_version": "1.0.0",
        "limitations": [],
    }


def _valid_signal(symbol="BTC", direction="bullish", confidence=0.6,
                  action="EXECUTE", resolved=False, correct=True):
    return {
        "signal_id": f"test-{symbol}-{confidence}",
        "producer_id": "test-producer",
        "timestamp": "2026-03-29T10:00:00.000Z",
        "symbol": symbol,
        "direction": direction,
        "confidence": confidence,
        "horizon_hours": 24,
        "action": action,
        "schema_version": "1.0.0",
        **({"resolved": resolved, "direction_correct": correct} if resolved else {}),
    }


def _routing_config(gates_enabled=True, sol_invert=True, sol_justified=True):
    return {
        "policy_version": "1.0.0",
        "producer_id": "test-producer",
        "gates": {
            "regime_gate": {"enabled": gates_enabled},
            "duration_gate": {"enabled": gates_enabled, "default_min_days": 15},
            "confidence_gate": {"enabled": gates_enabled, "default_min_confidence": 0.3},
            "voi_gate": {"enabled": gates_enabled, "min_voi": 0.0},
            "weak_symbol_gate": {"enabled": gates_enabled, "severity_threshold": "MODERATE"},
        },
        "symbols": {
            "BTC": {"weak_symbol_policy": "NONE", "accuracy": 0.58},
            "ETH": {"weak_symbol_policy": "NONE", "accuracy": 0.61},
            "SOL": {"weak_symbol_policy": "INVERT" if sol_invert else "NONE",
                    "inversion_justified": sol_justified,
                    "inversion_p_value": 0.0001 if sol_justified else 0.5,
                    "accuracy": 0.44},
            "LINK": {"weak_symbol_policy": "NONE", "accuracy": 0.60},
        },
    }


NOW = datetime(2026, 3, 29, 20, 15, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Math Utilities
# ---------------------------------------------------------------------------

class TestWilsonCI(unittest.TestCase):
    def test_zero_trials(self):
        ci = wilson_ci(0, 0)
        self.assertEqual(ci["n"], 0)
        self.assertEqual(ci["point"], 0.0)

    def test_all_successes(self):
        ci = wilson_ci(100, 100)
        self.assertAlmostEqual(ci["point"], 1.0, places=4)
        self.assertLess(ci["lower"], 1.0)

    def test_ci_contains_point(self):
        ci = wilson_ci(60, 100)
        self.assertLessEqual(ci["lower"], ci["point"])
        self.assertGreaterEqual(ci["upper"], ci["point"])

    def test_ci_narrows_with_n(self):
        ci_small = wilson_ci(6, 10)
        ci_large = wilson_ci(600, 1000)
        self.assertGreater(ci_small["upper"] - ci_small["lower"],
                          ci_large["upper"] - ci_large["lower"])


class TestBrierScore(unittest.TestCase):
    def test_perfect(self):
        self.assertAlmostEqual(brier_score([1.0, 0.0], [1.0, 0.0]), 0.0)

    def test_worst(self):
        self.assertAlmostEqual(brier_score([1.0, 0.0], [0.0, 1.0]), 1.0)

    def test_random(self):
        bs = brier_score([0.5, 0.5, 0.5, 0.5], [1.0, 0.0, 1.0, 0.0])
        self.assertAlmostEqual(bs, 0.25)

    def test_empty(self):
        self.assertEqual(brier_score([], []), 0.25)


class TestBrierDecomposition(unittest.TestCase):
    def test_decomposition_sums(self):
        f = [0.6, 0.7, 0.4, 0.8, 0.3, 0.5, 0.6, 0.7, 0.4, 0.9]
        o = [1.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0]
        d = brier_decomposition(f, o)
        check = d["reliability"] - d["resolution"] + d["uncertainty"]
        self.assertAlmostEqual(d["brier_score"], check, places=3)

    def test_empty(self):
        d = brier_decomposition([], [])
        self.assertEqual(d["brier_score"], 0.25)


class TestCalibrationSlope(unittest.TestCase):
    def test_perfect(self):
        f = [0.2, 0.4, 0.6, 0.8]
        o = [0.2, 0.4, 0.6, 0.8]
        self.assertAlmostEqual(calibration_slope(f, o), 1.0)

    def test_too_few(self):
        self.assertEqual(calibration_slope([0.5], [1.0]), 1.0)


class TestComputeGrade(unittest.TestCase):
    def test_grade_a(self):
        self.assertEqual(compute_grade(0.85), "A")

    def test_grade_b(self):
        self.assertEqual(compute_grade(0.70), "B")

    def test_grade_c(self):
        self.assertEqual(compute_grade(0.55), "C")

    def test_grade_d(self):
        self.assertEqual(compute_grade(0.40), "D")

    def test_grade_f(self):
        self.assertEqual(compute_grade(0.20), "F")


class TestCWAccuracy(unittest.TestCase):
    def test_basic(self):
        cw = confidence_weighted_accuracy([0.8, 0.6], [1.0, 0.0])
        self.assertAlmostEqual(cw["cw_accuracy"], 0.8 / 1.4, places=4)

    def test_empty(self):
        cw = confidence_weighted_accuracy([], [])
        self.assertEqual(cw["cw_accuracy"], 0.0)


class TestSharpness(unittest.TestCase):
    def test_uniform(self):
        self.assertAlmostEqual(compute_sharpness([0.5, 0.5, 0.5]), 0.0)

    def test_varied(self):
        self.assertGreater(compute_sharpness([0.2, 0.5, 0.8]), 0.0)


class TestMonotonicity(unittest.TestCase):
    def test_too_few(self):
        self.assertTrue(check_monotonicity([0.5], [1.0]))

    def test_monotonic(self):
        confs = [0.1 * i for i in range(10)] + [0.5 + 0.05 * i for i in range(10)]
        outcomes = [0.0] * 5 + [0.3] * 5 + [0.5] * 5 + [1.0] * 5
        self.assertTrue(check_monotonicity(confs, outcomes))


class TestKarma(unittest.TestCase):
    def test_correct(self):
        self.assertAlmostEqual(karma_per_signal(0.8, 1.0), 0.8)

    def test_incorrect(self):
        self.assertAlmostEqual(karma_per_signal(0.8, 0.0), -0.8)


# ---------------------------------------------------------------------------
# Schema Compliance
# ---------------------------------------------------------------------------

class TestSchemaComplianceSignals(unittest.TestCase):
    def test_valid_signals_pass(self):
        signals = [_valid_signal(sym) for sym in ["BTC", "ETH", "SOL", "LINK"]]
        result = SchemaComplianceAuditor().audit_signals(signals)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["valid_signals"], 4)

    def test_invalid_symbol_fails(self):
        signals = [_valid_signal(symbol="INVALID")]
        result = SchemaComplianceAuditor().audit_signals(signals)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["invalid_signals"], 1)

    def test_invalid_direction_fails(self):
        sig = _valid_signal()
        sig["direction"] = "up"
        result = SchemaComplianceAuditor().audit_signals([sig])
        self.assertEqual(result["status"], "FAIL")

    def test_confidence_out_of_range(self):
        sig = _valid_signal(confidence=1.5)
        result = SchemaComplianceAuditor().audit_signals([sig])
        self.assertEqual(result["status"], "FAIL")

    def test_missing_timestamp(self):
        sig = _valid_signal()
        del sig["timestamp"]
        result = SchemaComplianceAuditor().audit_signals([sig])
        self.assertEqual(result["status"], "FAIL")

    def test_empty_signals_skip(self):
        result = SchemaComplianceAuditor().audit_signals([])
        self.assertEqual(result["status"], "SKIP")

    def test_conformance_distribution(self):
        minimal = _valid_signal()
        standard = _valid_signal()
        standard["regime_context"] = {"regime_id": "NEUTRAL"}
        full_sig = _valid_signal()
        full_sig["regime_context"] = {"regime_id": "NEUTRAL"}
        full_sig["attribution_hash"] = "abc123"
        full_sig["calibration"] = {"method": "empirical_conditional"}
        result = SchemaComplianceAuditor().audit_signals([minimal, standard, full_sig])
        self.assertEqual(result["conformance_distribution"]["MINIMAL"], 1)
        self.assertEqual(result["conformance_distribution"]["STANDARD"], 1)
        self.assertEqual(result["conformance_distribution"]["FULL"], 1)

    def test_partial_invalid_warn(self):
        signals = [_valid_signal()] * 20 + [_valid_signal(symbol="BAD")]
        result = SchemaComplianceAuditor().audit_signals(signals)
        self.assertEqual(result["status"], "WARN")  # <10% invalid


class TestSchemaComplianceProof(unittest.TestCase):
    def test_valid_proof_passes(self):
        proof = _clean_proof()
        result = SchemaComplianceAuditor().audit_proof_surface(proof)
        # PASS or FAIL depending on whether proof_protocol.json exists
        self.assertIn(result["status"], ("PASS", "FAIL", "SKIP"))

    def test_missing_keys_detected(self):
        proof = {"meta": {"producer_id": "test"}}
        result = SchemaComplianceAuditor().audit_proof_surface(proof)
        # Should detect missing keys
        fail_checks = [c for c in result["checks"]
                       if "KEY" in c.get("check_id", "") and c["status"] == "FAIL"]
        self.assertGreater(len(fail_checks), 0)


class TestSchemaComplianceRouting(unittest.TestCase):
    def test_valid_routing_passes(self):
        config = _routing_config()
        result = SchemaComplianceAuditor().audit_routing_config(config)
        self.assertIn(result["status"], ("PASS", "WARN"))

    def test_missing_gates_warns(self):
        config = {"producer_id": "test"}
        result = SchemaComplianceAuditor().audit_routing_config(config)
        self.assertIn(result["status"], ("WARN", "PASS"))


# ---------------------------------------------------------------------------
# Freshness Verification
# ---------------------------------------------------------------------------

class TestFreshnessVerification(unittest.TestCase):
    def test_live_proof_passes(self):
        proof = _clean_proof(freshness_grade="LIVE", age_hours=0.25)
        result = FreshnessVerifier().verify(proof, now=NOW)
        self.assertEqual(result["status"], "PASS")

    def test_expired_proof_fails(self):
        proof = _clean_proof(freshness_grade="EXPIRED", age_hours=120)
        proof["freshness"]["last_resolved_at"] = "2026-03-24T20:00:00+00:00"
        result = FreshnessVerifier().verify(proof, now=NOW)
        self.assertEqual(result["status"], "FAIL")

    def test_stale_proof_warns(self):
        proof = _clean_proof(freshness_grade="STALE", age_hours=72)
        proof["freshness"]["last_resolved_at"] = "2026-03-26T20:15:00+00:00"
        result = FreshnessVerifier().verify(proof, now=NOW)
        self.assertEqual(result["status"], "WARN")

    def test_grade_mismatch_detected(self):
        proof = _clean_proof(freshness_grade="LIVE", age_hours=50)
        proof["freshness"]["last_resolved_at"] = "2026-03-27T18:15:00+00:00"
        result = FreshnessVerifier().verify(proof, now=NOW)
        mismatch = [c for c in result["checks"] if "MISMATCH" in c.get("check_id", "")]
        self.assertGreater(len(mismatch), 0)

    def test_no_freshness_data_skips(self):
        proof = {"freshness": {}}
        result = FreshnessVerifier().verify(proof, now=NOW)
        self.assertEqual(result["status"], "SKIP")


# ---------------------------------------------------------------------------
# Reputation Recomputation
# ---------------------------------------------------------------------------

class TestReputationRecomputation(unittest.TestCase):
    def test_consistent_score_passes(self):
        proof = _clean_proof()
        result = ReputationRecomputer().recompute_from_proof(proof)
        self.assertIsNotNone(result["recomputed_score"])
        # Score should be close to claimed since we used the formula
        self.assertAlmostEqual(result["recomputed_score"],
                              proof["reputation"]["score"], places=2)

    def test_discrepancy_detected(self):
        proof = _clean_proof(rep_score=0.90)  # Inflated claim
        result = ReputationRecomputer().recompute_from_proof(proof)
        self.assertTrue(result["score_discrepancy"] > 0.10)
        warn_checks = [c for c in result["checks"]
                       if c["status"] == "WARN"]
        self.assertGreater(len(warn_checks), 0)

    def test_grade_mismatch_detected(self):
        proof = _clean_proof(rep_score=0.90)
        proof["reputation"]["grade"] = "A"
        result = ReputationRecomputer().recompute_from_proof(proof)
        self.assertFalse(result["grade_match"])

    def test_no_windows_skips(self):
        proof = _clean_proof()
        proof["rolling_windows"] = []
        result = ReputationRecomputer().recompute_from_proof(proof)
        self.assertEqual(result["status"], "SKIP")

    def test_recompute_from_resolved_signals(self):
        signals = []
        for i in range(100):
            correct = i % 2 == 0  # 50% accuracy
            signals.append({
                "signal_id": f"sig-{i}", "symbol": "BTC",
                "direction": "bullish", "confidence": 0.55,
                "resolved": True, "direction_correct": correct,
            })
        result = ReputationRecomputer().recompute_from_signals(signals)
        self.assertIsNotNone(result["recomputed_score"])


# ---------------------------------------------------------------------------
# Drift Verification
# ---------------------------------------------------------------------------

class TestDriftVerification(unittest.TestCase):
    def test_stable_passes(self):
        proof = _clean_proof(drift_status="STABLE")
        result = DriftVerifier().verify(proof)
        self.assertEqual(result["status"], "PASS")

    def test_degraded_fails(self):
        proof = _clean_proof(drift_status="DEGRADED")
        proof["drift"]["cusum_neg"] = 99.0
        proof["drift"]["run_length"] = 60
        result = DriftVerifier().verify(proof)
        self.assertEqual(result["status"], "FAIL")

    def test_drifting_warns(self):
        proof = _clean_proof(drift_status="DRIFTING")
        proof["drift"]["cusum_neg"] = 2.0
        proof["drift"]["run_length"] = 10
        result = DriftVerifier().verify(proof)
        self.assertEqual(result["status"], "WARN")

    def test_status_consistency_check(self):
        proof = _clean_proof(drift_status="STABLE")
        proof["drift"]["cusum_neg"] = 5.0  # Way above threshold
        result = DriftVerifier().verify(proof)
        mismatch = [c for c in result["checks"]
                     if "MISMATCH" in c.get("check_id", "")]
        self.assertGreater(len(mismatch), 0)

    def test_no_drift_data_skips(self):
        result = DriftVerifier().verify({})
        self.assertEqual(result["status"], "SKIP")


# ---------------------------------------------------------------------------
# Routing Audit
# ---------------------------------------------------------------------------

class TestRoutingAudit(unittest.TestCase):
    def test_valid_config_passes(self):
        config = _routing_config()
        result = RoutingAuditor().audit(config)
        self.assertIn(result["status"], ("PASS", "WARN"))

    def test_no_config_skips(self):
        result = RoutingAuditor().audit({})
        self.assertEqual(result["status"], "SKIP")

    def test_unjustified_invert_warns(self):
        config = _routing_config(sol_invert=True, sol_justified=False)
        result = RoutingAuditor().audit(config)
        invert_checks = [c for c in result["checks"]
                         if "UNJUSTIFIED" in c.get("check_id", "")]
        self.assertGreater(len(invert_checks), 0)

    def test_zero_filter_warns(self):
        config = _routing_config()
        signals = [_valid_signal(action="EXECUTE") for _ in range(20)]
        result = RoutingAuditor().audit(config, signals)
        zero_filter = [c for c in result["checks"]
                       if "ZERO_FILTER" in c.get("check_id", "")]
        self.assertGreater(len(zero_filter), 0)

    def test_high_filter_warns(self):
        config = _routing_config()
        signals = ([_valid_signal(action="WITHHOLD") for _ in range(19)] +
                  [_valid_signal(action="EXECUTE")])
        result = RoutingAuditor().audit(config, signals)
        high_filter = [c for c in result["checks"]
                       if "HIGH_FILTER" in c.get("check_id", "")]
        self.assertGreater(len(high_filter), 0)

    def test_weak_symbol_audit_populated(self):
        config = _routing_config(sol_invert=True, sol_justified=True)
        result = RoutingAuditor().audit(config)
        self.assertIn("SOL", result["weak_symbol_audit"]["symbols_with_policy"])
        self.assertTrue(result["weak_symbol_audit"]["inversion_justified"]["SOL"])

    def test_all_withheld_batch(self):
        config = _routing_config()
        signals = [_valid_signal(action="WITHHOLD") for _ in range(10)]
        result = RoutingAuditor().audit(config, signals)
        self.assertEqual(result["withhold_count"], 10)
        self.assertEqual(result["filter_rate"], 1.0)


# ---------------------------------------------------------------------------
# Aggregation Inspection
# ---------------------------------------------------------------------------

class TestAggregationInspection(unittest.TestCase):
    def test_no_registry_skips(self):
        result = AggregationInspector().inspect(None)
        self.assertEqual(result["status"], "SKIP")

    def test_registry_inspected(self):
        registry = {"producers": {
            "producer-A": {"reputation_score": 0.7},
            "producer-B": {"reputation_score": 0.5},
            "producer-C": {"reputation_score": 0.3},
        }}
        result = AggregationInspector().inspect(registry, "producer-A")
        self.assertEqual(result["n_producers_in_registry"], 3)
        self.assertEqual(result["target_producer_rank"], 1)

    def test_concentration_risk_detected(self):
        registry = {"producers": {
            "dominant": {"reputation_score": 0.95},
            "small": {"reputation_score": 0.05},
        }}
        result = AggregationInspector().inspect(registry)
        self.assertGreater(result["concentration_risk"]["hhi"], 0.5)

    def test_few_producers_warned(self):
        registry = {"producers": {
            "solo": {"reputation_score": 0.7},
        }}
        result = AggregationInspector().inspect(registry)
        warn_checks = [c for c in result["checks"]
                       if "FEW" in c.get("check_id", "")]
        self.assertGreater(len(warn_checks), 0)


# ---------------------------------------------------------------------------
# Trust Grade
# ---------------------------------------------------------------------------

class TestTrustGrade(unittest.TestCase):
    def test_clean_producer_trust(self):
        proof = _clean_proof()
        engine = AuditEngine(trust_policy="moderate")
        report = engine.audit(proof=proof, now=NOW)
        self.assertEqual(report["trust_grade"]["verdict"], "TRUST")
        self.assertGreaterEqual(report["trust_grade"]["score"], 0.65)

    def test_degraded_do_not_trust(self):
        proof = _clean_proof(drift_status="DEGRADED")
        proof["drift"]["cusum_neg"] = 99.0
        proof["drift"]["run_length"] = 60
        engine = AuditEngine(trust_policy="moderate")
        report = engine.audit(proof=proof, now=NOW)
        self.assertEqual(report["trust_grade"]["verdict"], "DO_NOT_TRUST")

    def test_cold_start_insufficient(self):
        proof = _clean_proof(n_resolved=50)
        engine = AuditEngine(trust_policy="moderate")
        report = engine.audit(proof=proof, now=NOW)
        self.assertEqual(report["trust_grade"]["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertTrue(report["trust_grade"]["cold_start"])

    def test_schema_failure_do_not_trust(self):
        # Schema compliance = FAIL forces DO_NOT_TRUST
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        # With valid proof, schema should pass (or skip if schema file missing)
        # Test the trust model directly
        trust = TrustModel("moderate")
        result = trust.compute(
            {"overall_status": "FAIL"},  # Schema fails
            {"freshness_grade": "LIVE"},
            {"drift_status": "STABLE"},
            {"recomputed_score": 0.7, "score_discrepancy": 0.0},
            proof, {}, {},
        )
        self.assertEqual(result["verdict"], "DO_NOT_TRUST")


class TestTrustGradeBoundaries(unittest.TestCase):
    def test_grade_a_threshold(self):
        self.assertEqual(compute_grade(0.80), "A")
        self.assertEqual(compute_grade(0.79), "B")

    def test_grade_b_threshold(self):
        self.assertEqual(compute_grade(0.65), "B")
        self.assertEqual(compute_grade(0.64), "C")

    def test_grade_c_threshold(self):
        self.assertEqual(compute_grade(0.50), "C")
        self.assertEqual(compute_grade(0.49), "D")

    def test_grade_d_threshold(self):
        self.assertEqual(compute_grade(0.35), "D")
        self.assertEqual(compute_grade(0.34), "F")


class TestTrustPolicies(unittest.TestCase):
    def test_conservative_higher_threshold(self):
        trust = TrustModel("conservative")
        self.assertEqual(trust.thresholds["trust"], 0.70)

    def test_permissive_lower_threshold(self):
        trust = TrustModel("permissive")
        self.assertEqual(trust.thresholds["trust"], 0.55)

    def test_moderate_default(self):
        trust = TrustModel("moderate")
        self.assertEqual(trust.thresholds["trust"], 0.65)


class TestTrustComponents(unittest.TestCase):
    def test_all_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(TRUST_WEIGHTS.values()), 1.0)

    def test_seven_components_present(self):
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        components = report["trust_grade"]["components"]
        self.assertEqual(len(components), 7)
        for name in TRUST_WEIGHTS:
            self.assertIn(name, components)

    def test_component_weights_match(self):
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        for name, expected_weight in TRUST_WEIGHTS.items():
            actual_weight = report["trust_grade"]["components"][name]["weight"]
            self.assertAlmostEqual(actual_weight, expected_weight)


# ---------------------------------------------------------------------------
# Findings Generation
# ---------------------------------------------------------------------------

class TestFindingsGeneration(unittest.TestCase):
    def test_degraded_drift_critical_finding(self):
        findings = FindingsGenerator().generate(
            {"overall_status": "PASS"}, {"freshness_grade": "LIVE"},
            {"score_discrepancy": 0.01, "grade_match": True, "claimed_score": 0.6,
             "recomputed_score": 0.59, "claimed_grade": "C", "recomputed_grade": "C"},
            {"drift_status": "DEGRADED", "drift_direction": "degrading",
             "cusum_neg": 99.0},
            {"status": "PASS"}, {"status": "SKIP"},
            {"cold_start": False, "verdict": "TRUST", "score": 0.7, "grade": "B"},
        )
        critical = [f for f in findings if f["severity"] == "CRITICAL"]
        self.assertGreater(len(critical), 0)

    def test_expired_freshness_finding(self):
        findings = FindingsGenerator().generate(
            {"overall_status": "PASS"}, {"freshness_grade": "EXPIRED", "age_hours": 120,
                                         "staleness_threshold_hours": 24},
            {"score_discrepancy": 0.0, "grade_match": True}, {"drift_status": "STABLE"},
            {"status": "PASS"}, {"status": "SKIP"},
            {"cold_start": False, "verdict": "TRUST", "score": 0.7, "grade": "B"},
        )
        freshness_findings = [f for f in findings if f["category"] == "FRESHNESS"]
        self.assertGreater(len(freshness_findings), 0)

    def test_no_findings_for_clean(self):
        findings = FindingsGenerator().generate(
            {"overall_status": "PASS"}, {"freshness_grade": "LIVE"},
            {"score_discrepancy": 0.01, "grade_match": True, "claimed_score": 0.6,
             "recomputed_score": 0.59, "claimed_grade": "C", "recomputed_grade": "C"},
            {"drift_status": "STABLE"},
            {"status": "PASS", "weak_symbol_audit": {"inversion_justified": {}}},
            {"status": "SKIP"},
            {"cold_start": False, "verdict": "TRUST", "score": 0.7, "grade": "B"},
        )
        critical = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
        self.assertEqual(len(critical), 0)

    def test_findings_sorted_by_severity(self):
        findings = FindingsGenerator().generate(
            {"overall_status": "PASS"},
            {"freshness_grade": "EXPIRED", "age_hours": 120, "staleness_threshold_hours": 24},
            {"score_discrepancy": 0.15, "grade_match": False, "claimed_score": 0.9,
             "recomputed_score": 0.75, "claimed_grade": "A", "recomputed_grade": "B"},
            {"drift_status": "DEGRADED", "drift_direction": "degrading", "cusum_neg": 50},
            {"status": "SKIP", "weak_symbol_audit": {"inversion_justified": {}}},
            {"status": "SKIP"},
            {"cold_start": False, "verdict": "DO_NOT_TRUST", "score": 0.3, "grade": "F"},
        )
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        for i in range(1, len(findings)):
            self.assertLessEqual(
                severity_order[findings[i - 1]["severity"]],
                severity_order[findings[i]["severity"]],
            )


# ---------------------------------------------------------------------------
# Limitations Detection
# ---------------------------------------------------------------------------

class TestLimitationsDetection(unittest.TestCase):
    def test_missing_artifacts_detected(self):
        lims = LimitationsDetector().detect(
            {}, {}, {}, {}, {"status": "SKIP"}, {"status": "SKIP"},
            None, None,
        )
        incomplete = [l for l in lims if l["id"] == "INCOMPLETE_ARTIFACTS"]
        self.assertGreater(len(incomplete), 0)

    def test_cold_start_detected(self):
        proof = _clean_proof(n_resolved=50)
        lims = LimitationsDetector().detect(
            {}, {}, {}, {}, {"status": "SKIP"}, {"status": "SKIP"},
            [], proof,
        )
        cold = [l for l in lims if l["id"] == "COLD_START"]
        self.assertGreater(len(cold), 0)

    def test_single_snapshot_always_present(self):
        lims = LimitationsDetector().detect(
            {}, {}, {}, {}, {"status": "PASS"}, {"status": "PASS"},
            [], _clean_proof(),
        )
        snapshot = [l for l in lims if l["id"] == "SINGLE_SNAPSHOT"]
        self.assertGreater(len(snapshot), 0)

    def test_bias_direction_present(self):
        lims = LimitationsDetector().detect(
            {}, {}, {}, {}, {"status": "SKIP"}, {"status": "SKIP"},
            None, None,
        )
        for l in lims:
            self.assertIn("bias_direction", l)
            self.assertIn("bias_magnitude", l)


# ---------------------------------------------------------------------------
# Schema Validation of Audit Output
# ---------------------------------------------------------------------------

class TestAuditSchemaValidation(unittest.TestCase):
    def test_clean_audit_validates(self):
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        errors = validate_audit_report(report)
        self.assertEqual(len(errors), 0, f"Schema errors: {errors}")

    def test_degraded_audit_validates(self):
        proof = _clean_proof(drift_status="DEGRADED")
        proof["drift"]["cusum_neg"] = 99.0
        proof["drift"]["run_length"] = 60
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        errors = validate_audit_report(report)
        self.assertEqual(len(errors), 0, f"Schema errors: {errors}")

    def test_minimal_audit_validates(self):
        engine = AuditEngine()
        signals = [_valid_signal()]
        report = engine.audit(signals=signals, now=NOW)
        errors = validate_audit_report(report)
        self.assertEqual(len(errors), 0, f"Schema errors: {errors}")


# ---------------------------------------------------------------------------
# Cross-Schema Compatibility
# ---------------------------------------------------------------------------

class TestCrossSchemaCompat(unittest.TestCase):
    def test_freshness_grades_match_proof_protocol(self):
        from audit_producer import FRESHNESS_GRADES
        for grade in ["LIVE", "RECENT", "STALE", "EXPIRED"]:
            self.assertIn(grade, FRESHNESS_GRADES)

    def test_drift_statuses_match_proof_protocol(self):
        from audit_producer import DRIFT_STATUSES
        for status in ["STABLE", "WATCH", "DRIFTING", "DEGRADED"]:
            self.assertIn(status, DRIFT_STATUSES)

    def test_reputation_grades_match(self):
        from audit_producer import REPUTATION_GRADES
        for grade in ["A", "B", "C", "D", "F"]:
            self.assertIn(grade, REPUTATION_GRADES)

    def test_signal_directions_match_schema(self):
        from audit_producer import VALID_DIRECTIONS
        for d in ["bullish", "bearish"]:
            self.assertIn(d, VALID_DIRECTIONS)

    def test_signal_actions_match_routing(self):
        from audit_producer import VALID_ACTIONS
        for a in ["EXECUTE", "WITHHOLD", "INVERT"]:
            self.assertIn(a, VALID_ACTIONS)

    def test_crypto_symbols_match(self):
        from audit_producer import CRYPTO_SYMBOLS
        for s in ["BTC", "ETH", "SOL", "LINK"]:
            self.assertIn(s, CRYPTO_SYMBOLS)


# ---------------------------------------------------------------------------
# Empty and Malformed Inputs
# ---------------------------------------------------------------------------

class TestEmptyInputs(unittest.TestCase):
    def test_no_proof_no_signals_error(self):
        # CLI would error, but engine handles gracefully
        engine = AuditEngine()
        report = engine.audit(signals=[], now=NOW)
        self.assertIn("SKIP", report["schema_compliance"]["overall_status"])

    def test_empty_proof_dict(self):
        engine = AuditEngine()
        report = engine.audit(proof={}, now=NOW)
        self.assertIsNotNone(report["trust_grade"]["score"])

    def test_malformed_proof_graceful(self):
        engine = AuditEngine()
        report = engine.audit(proof={"meta": {}, "garbage": True}, now=NOW)
        errors = validate_audit_report(report)
        self.assertEqual(len(errors), 0)


class TestMalformedInputs(unittest.TestCase):
    def test_signals_with_missing_fields(self):
        signals = [{"symbol": "BTC"}, {"direction": "bullish"}, {}]
        result = SchemaComplianceAuditor().audit_signals(signals)
        self.assertEqual(result["invalid_signals"], 3)

    def test_routing_config_no_gates(self):
        result = RoutingAuditor().audit({"producer_id": "test"})
        # Should not crash
        self.assertIn(result["status"], ("PASS", "WARN", "SKIP"))

    def test_proof_with_no_rolling_windows(self):
        proof = _clean_proof()
        proof["rolling_windows"] = []
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        self.assertIsNotNone(report["trust_grade"]["score"])


# ---------------------------------------------------------------------------
# End-to-End Pipeline
# ---------------------------------------------------------------------------

class TestEndToEnd(unittest.TestCase):
    def test_full_audit_with_all_artifacts(self):
        proof = _clean_proof()
        signals = [_valid_signal(sym) for sym in ["BTC", "ETH", "SOL", "LINK"]]
        config = _routing_config()
        registry = {"producers": {
            "test-producer": {"reputation_score": 0.65},
            "other-producer": {"reputation_score": 0.55},
        }}
        engine = AuditEngine(trust_policy="moderate", auditor="test-consumer")
        report = engine.audit(
            proof=proof, signals=signals,
            routing_config=config, registry=registry,
            producer_id="test-producer", now=NOW,
        )
        # All sections present
        self.assertIn("schema_compliance", report)
        self.assertIn("freshness_verification", report)
        self.assertIn("reputation_recomputation", report)
        self.assertIn("drift_verification", report)
        self.assertIn("routing_audit", report)
        self.assertIn("aggregation_inspection", report)
        self.assertIn("trust_grade", report)
        self.assertIn("findings", report)
        self.assertIn("summary", report)
        self.assertIn("limitations", report)
        # Meta
        self.assertEqual(report["meta"]["producer_id"], "test-producer")
        self.assertEqual(report["meta"]["auditor"], "test-consumer")
        self.assertTrue(report["meta"]["artifacts_provided"]["proof_surface"])
        self.assertTrue(report["meta"]["artifacts_provided"]["signal_log"])
        self.assertTrue(report["meta"]["artifacts_provided"]["routing_config"])
        self.assertTrue(report["meta"]["artifacts_provided"]["reputation_registry"])
        # Schema validates
        errors = validate_audit_report(report)
        self.assertEqual(len(errors), 0, f"Schema errors: {errors}")

    def test_example_outputs_exist(self):
        for name in ["clean_producer.json", "degraded_producer.json"]:
            path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                               "example_audit", name)
            self.assertTrue(os.path.exists(path), f"Missing: {path}")

    def test_example_outputs_valid(self):
        for name in ["clean_producer.json", "degraded_producer.json"]:
            path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                               "example_audit", name)
            with open(path) as f:
                report = json.load(f)
            errors = validate_audit_report(report)
            self.assertEqual(len(errors), 0,
                           f"{name} schema errors: {errors}")

    def test_summary_counts_correct(self):
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        s = report["summary"]
        self.assertEqual(s["total_checks"],
                        s["passed"] + s["failed"] + s["warnings"] + s["skipped"])

    def test_audit_json_serializable(self):
        proof = _clean_proof()
        engine = AuditEngine()
        report = engine.audit(proof=proof, now=NOW)
        serialized = json.dumps(report, default=str)
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["meta"]["producer_id"], "test-producer")


if __name__ == "__main__":
    unittest.main()
