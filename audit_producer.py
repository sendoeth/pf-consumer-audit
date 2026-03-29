#!/usr/bin/env python3
"""
Post Fiat Consumer Audit & Trust Verification Toolkit

Standalone CLI + library for auditing any signal producer against the
Post Fiat companion protocol stack. Self-contained — no cross-repo imports.

Usage:
    python3 audit_producer.py --proof proof_surface.json --signals signals.json
    python3 audit_producer.py --proof proof.json --routing config.json --json
    python3 audit_producer.py --proof proof.json -o audit_report.json --validate
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AUDIT_VERSION = "1.0.0"
SIGNAL_SCHEMA_VERSION = "1.0.0"
RESOLUTION_PROTOCOL_VERSION = "1.0.0"
ROUTING_PROTOCOL_VERSION = "1.0.0"
AGGREGATION_PROTOCOL_VERSION = "1.0.0"
PROOF_PROTOCOL_VERSION = "1.0.0"
LIFECYCLE_VERSION = "1.0.0"

CRYPTO_SYMBOLS = {"BTC", "ETH", "SOL", "LINK"}
VALID_DIRECTIONS = {"bullish", "bearish"}
VALID_ACTIONS = {"EXECUTE", "WITHHOLD", "INVERT"}
FRESHNESS_GRADES = {"LIVE", "RECENT", "STALE", "EXPIRED"}
DRIFT_STATUSES = {"STABLE", "WATCH", "DRIFTING", "DEGRADED"}
REPUTATION_GRADES = {"A", "B", "C", "D", "F"}

# Reputation formula v2 weights (from pf-resolution-protocol)
REP_WEIGHTS = {
    "calibration_quality": 0.20,
    "binary_accuracy": 0.15,
    "confidence_weighted_accuracy": 0.20,
    "abstention_discipline": 0.10,
    "confidence_sharpness": 0.10,
    "karma_validation": 0.10,
    "calibration_monotonicity": 0.15,
}

# Proof-protocol simplified reputation weights
PROOF_REP_WEIGHTS = {
    "accuracy": 0.35,
    "calibration": 0.20,
    "reliability": 0.20,
    "baseline": 0.25,
}

# Trust model weights
TRUST_WEIGHTS = {
    "schema_compliance": 0.15,
    "freshness": 0.15,
    "drift_health": 0.15,
    "reputation_consistency": 0.20,
    "signal_volume": 0.10,
    "calibration_quality": 0.15,
    "routing_discipline": 0.10,
}

# Trust policy thresholds
TRUST_POLICIES = {
    "conservative": {"trust": 0.70, "caution": 0.55},
    "moderate": {"trust": 0.65, "caution": 0.50},
    "permissive": {"trust": 0.55, "caution": 0.40},
}

GRADE_THRESHOLDS = [
    ("A", 0.80), ("B", 0.65), ("C", 0.50), ("D", 0.35), ("F", 0.0)
]

# Minimum signals for non-cold-start assessment
COLD_START_THRESHOLD = 100


# ---------------------------------------------------------------------------
# Math Utilities (self-contained, duplicated from companion repos)
# ---------------------------------------------------------------------------

def wilson_ci(successes: int, trials: int, z: float = 1.645) -> Dict[str, Any]:
    """Wilson score confidence interval for binomial proportion."""
    if trials == 0:
        return {"point": 0.0, "lower": 0.0, "upper": 0.0, "n": 0}
    p = successes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    spread = z * math.sqrt((p * (1 - p) + z * z / (4 * trials)) / trials) / denom
    return {
        "point": round(p, 6),
        "lower": round(max(0, centre - spread), 6),
        "upper": round(min(1, centre + spread), 6),
        "n": trials,
    }


def brier_score(forecasts: List[float], outcomes: List[float]) -> float:
    """Mean Brier score. 0=perfect, 0.25=random for balanced binary."""
    if not forecasts:
        return 0.25
    return sum((f - o) ** 2 for f, o in zip(forecasts, outcomes)) / len(forecasts)


def brier_decomposition(forecasts: List[float], outcomes: List[float],
                        n_bins: int = 10) -> Dict[str, float]:
    """Murphy-Winkler decomposition: BS = reliability - resolution + uncertainty."""
    n = len(forecasts)
    if n == 0:
        return {"brier_score": 0.25, "reliability": 0.0, "resolution": 0.0,
                "uncertainty": 0.25}
    base_rate = sum(outcomes) / n
    uncertainty = base_rate * (1 - base_rate)
    bins: Dict[int, List[Tuple[float, float]]] = {}
    for f, o in zip(forecasts, outcomes):
        b = min(int(f * n_bins), n_bins - 1)
        bins.setdefault(b, []).append((f, o))
    reliability = 0.0
    resolution = 0.0
    for b, pairs in bins.items():
        n_k = len(pairs)
        f_k = sum(f for f, _ in pairs) / n_k
        o_k = sum(o for _, o in pairs) / n_k
        reliability += n_k * (f_k - o_k) ** 2
        resolution += n_k * (o_k - base_rate) ** 2
    reliability /= n
    resolution /= n
    bs = brier_score(forecasts, outcomes)
    return {
        "brier_score": round(bs, 6),
        "reliability": round(reliability, 6),
        "resolution": round(resolution, 6),
        "uncertainty": round(uncertainty, 6),
    }


def calibration_slope(forecasts: List[float], outcomes: List[float]) -> float:
    """OLS slope of outcomes on forecasts. 1.0 = perfect calibration."""
    n = len(forecasts)
    if n < 3:
        return 1.0
    mean_f = sum(forecasts) / n
    mean_o = sum(outcomes) / n
    num = sum((f - mean_f) * (o - mean_o) for f, o in zip(forecasts, outcomes))
    den = sum((f - mean_f) ** 2 for f in forecasts)
    if abs(den) < 1e-12:
        return 1.0
    return round(num / den, 6)


def compute_grade(score: float) -> str:
    """Map 0-1 score to letter grade."""
    for grade, threshold in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def confidence_weighted_accuracy(confidences: List[float],
                                  outcomes: List[float]) -> Dict[str, float]:
    """Compute confidence-weighted accuracy."""
    if not confidences:
        return {"cw_accuracy": 0.0, "binary_accuracy": 0.0, "delta": 0.0}
    total_weight = sum(confidences)
    if total_weight < 1e-12:
        return {"cw_accuracy": 0.0, "binary_accuracy": 0.0, "delta": 0.0}
    cw = sum(c * o for c, o in zip(confidences, outcomes)) / total_weight
    binary = sum(outcomes) / len(outcomes)
    return {
        "cw_accuracy": round(cw, 6),
        "binary_accuracy": round(binary, 6),
        "delta": round(cw - binary, 6),
    }


def compute_sharpness(forecasts: List[float]) -> float:
    """Variance of forecast probabilities."""
    if len(forecasts) < 2:
        return 0.0
    mean = sum(forecasts) / len(forecasts)
    return sum((f - mean) ** 2 for f in forecasts) / len(forecasts)


def check_monotonicity(confidences: List[float], outcomes: List[float]) -> bool:
    """Check if accuracy increases with confidence bracket."""
    if len(confidences) < 10:
        return True  # Not enough data
    buckets: Dict[int, List[float]] = {}
    for c, o in zip(confidences, outcomes):
        b = min(int(c * 5), 4)  # 5 brackets
        buckets.setdefault(b, []).append(o)
    accs = []
    for b in sorted(buckets.keys()):
        if len(buckets[b]) >= 3:
            accs.append(sum(buckets[b]) / len(buckets[b]))
    if len(accs) < 2:
        return True
    for i in range(1, len(accs)):
        if accs[i] < accs[i - 1] - 0.05:
            return False
    return True


def karma_per_signal(confidence: float, outcome: float) -> float:
    """Karma for one signal: confidence * (2*outcome - 1)."""
    return confidence * (2 * outcome - 1)


# ---------------------------------------------------------------------------
# Schema Loading
# ---------------------------------------------------------------------------

def _find_schema(name: str) -> Optional[Dict]:
    """Locate a companion repo schema by name."""
    search_paths = [
        os.path.join(os.path.dirname(__file__), name),
        os.path.expanduser(f"~/pf-proof-protocol/{name}"),
        os.path.expanduser(f"~/pf-signal-schema/{name}"),
        os.path.expanduser(f"~/pf-resolution-protocol/{name}"),
        os.path.expanduser(f"~/pf-routing-protocol/{name}"),
        os.path.expanduser(f"~/pf-aggregation-protocol/{name}"),
        os.path.expanduser(f"~/pf-lifecycle-pipeline/{name}"),
    ]
    for path in search_paths:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                continue
    return None


def _validate_json_schema(data: Dict, schema: Dict) -> List[str]:
    """Validate data against JSON Schema. Returns list of error strings."""
    try:
        import jsonschema
        validator = jsonschema.Draft202012Validator(schema)
        return [str(e.message) for e in validator.iter_errors(data)]
    except ImportError:
        return ["jsonschema not installed — cannot validate"]
    except Exception as e:
        return [f"Validation error: {e}"]


# ---------------------------------------------------------------------------
# Check Result Builder
# ---------------------------------------------------------------------------

def _check(check_id: str, status: str, description: str,
           detail: str = "", expected: Any = None, actual: Any = None,
           severity: str = "INFO") -> Dict[str, Any]:
    """Build a check_result dict."""
    result: Dict[str, Any] = {
        "check_id": check_id,
        "status": status,
        "description": description,
    }
    if detail:
        result["detail"] = detail
    if expected is not None:
        result["expected"] = expected
    if actual is not None:
        result["actual"] = actual
    if severity != "INFO":
        result["severity"] = severity
    return result


def _finding(finding_id: str, severity: str, category: str,
             title: str, description: str, recommendation: str,
             evidence: Any = None) -> Dict[str, Any]:
    """Build a finding dict."""
    f: Dict[str, Any] = {
        "finding_id": finding_id,
        "severity": severity,
        "category": category,
        "title": title,
        "description": description,
        "recommendation": recommendation,
    }
    if evidence is not None:
        f["evidence"] = evidence
    return f


# ---------------------------------------------------------------------------
# Schema Compliance Auditor
# ---------------------------------------------------------------------------

class SchemaComplianceAuditor:
    """Validate producer artifacts against companion repo schemas."""

    def audit_signals(self, signals: List[Dict]) -> Dict[str, Any]:
        """Validate signals against pf-signal-schema."""
        checks = []
        if not signals:
            return {
                "status": "SKIP",
                "total_signals": 0,
                "valid_signals": 0,
                "invalid_signals": 0,
                "checks": [_check("SCHEMA_SIGNAL_EMPTY", "SKIP",
                                  "No signals provided for validation.")],
            }

        valid = 0
        invalid = 0
        conformance = {"MINIMAL": 0, "STANDARD": 0, "FULL": 0, "INCOMPLETE": 0}
        errors_seen: Dict[str, int] = {}

        for sig in signals:
            issues = []
            symbol = sig.get("symbol", "")
            if symbol not in CRYPTO_SYMBOLS:
                issues.append(f"invalid symbol: {symbol}")
            direction = sig.get("direction", "")
            if direction not in VALID_DIRECTIONS:
                issues.append(f"invalid direction: {direction}")
            conf = sig.get("confidence")
            if conf is None or not (0 <= conf <= 1):
                issues.append(f"confidence out of range: {conf}")
            ts = sig.get("timestamp", "")
            if not ts:
                issues.append("missing timestamp")
            else:
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except (ValueError, AttributeError):
                    issues.append(f"invalid timestamp: {ts}")

            if issues:
                invalid += 1
                conformance["INCOMPLETE"] += 1
                for iss in issues:
                    errors_seen[iss] = errors_seen.get(iss, 0) + 1
            else:
                valid += 1
                has_regime = "regime_context" in sig
                has_attribution = "attribution_hash" in sig
                has_calibration = "calibration" in sig
                if has_regime and has_attribution and has_calibration:
                    conformance["FULL"] += 1
                elif has_regime:
                    conformance["STANDARD"] += 1
                else:
                    conformance["MINIMAL"] += 1

        status = "PASS" if invalid == 0 else ("WARN" if invalid < len(signals) * 0.1 else "FAIL")
        checks.append(_check(
            "SCHEMA_SIGNAL_VALIDATION", status,
            f"Validated {len(signals)} signals against signal schema.",
            detail=f"{valid} valid, {invalid} invalid.",
            expected="All valid", actual=f"{invalid} invalid",
            severity="HIGH" if status == "FAIL" else "LOW",
        ))

        common = sorted(errors_seen.items(), key=lambda x: -x[1])[:5]

        return {
            "status": status,
            "schema_version": SIGNAL_SCHEMA_VERSION,
            "total_signals": len(signals),
            "valid_signals": valid,
            "invalid_signals": invalid,
            "conformance_distribution": conformance,
            "common_errors": [f"{e} (x{c})" for e, c in common],
            "checks": checks,
        }

    def audit_proof_surface(self, proof: Dict) -> Dict[str, Any]:
        """Validate proof surface against proof_protocol.json."""
        checks = []
        schema = _find_schema("proof_protocol.json")
        if not schema:
            return {
                "status": "SKIP",
                "checks": [_check("SCHEMA_PROOF_MISSING", "SKIP",
                                  "proof_protocol.json not found. Cannot validate.")],
            }

        errors = _validate_json_schema(proof, schema)
        status = "PASS" if not errors else "FAIL"
        checks.append(_check(
            "SCHEMA_PROOF_VALIDATION", status,
            "Validated proof surface against proof_protocol.json.",
            detail=f"{len(errors)} schema errors found.",
            severity="CRITICAL" if errors else "INFO",
        ))

        # Check required top-level keys
        for key in ["meta", "freshness", "snapshot", "rolling_windows",
                     "drift", "reputation", "limitations"]:
            present = key in proof
            checks.append(_check(
                f"SCHEMA_PROOF_KEY_{key.upper()}", "PASS" if present else "FAIL",
                f"Proof surface has '{key}' key.",
                severity="HIGH" if not present else "INFO",
            ))

        return {
            "status": status,
            "schema_version": PROOF_PROTOCOL_VERSION,
            "n_schema_errors": len(errors),
            "schema_errors": errors[:10],
            "checks": checks,
        }

    def audit_routing_config(self, config: Dict) -> Dict[str, Any]:
        """Validate routing config against routing_policy.json."""
        checks = []
        schema = _find_schema("routing_policy.json")

        if schema:
            errors = _validate_json_schema(config, schema)
            status = "PASS" if not errors else "WARN"
            checks.append(_check(
                "SCHEMA_ROUTING_VALIDATION", status,
                "Validated routing config against routing_policy.json.",
                detail=f"{len(errors)} schema errors.",
                severity="MEDIUM" if errors else "INFO",
            ))
        else:
            # Structural validation without schema
            has_gates = "gates" in config
            has_symbols = "symbols" in config
            status = "PASS" if (has_gates and has_symbols) else "WARN"
            checks.append(_check(
                "SCHEMA_ROUTING_STRUCTURE", status,
                "Routing config has 'gates' and 'symbols' keys.",
                severity="MEDIUM" if not (has_gates and has_symbols) else "INFO",
            ))

        return {
            "status": status,
            "config_version": config.get("policy_version", "unknown"),
            "n_schema_errors": len(checks),
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Freshness Verifier
# ---------------------------------------------------------------------------

class FreshnessVerifier:
    """Verify proof surface freshness."""

    def verify(self, proof: Dict, now: Optional[datetime] = None) -> Dict[str, Any]:
        if now is None:
            now = datetime.now(timezone.utc)

        freshness = proof.get("freshness", {})
        grade = freshness.get("freshness_grade", "UNKNOWN")
        age = freshness.get("age_hours")
        threshold = freshness.get("staleness_threshold_hours", 24)
        last_resolved = freshness.get("last_resolved_at")
        checks = []

        # Recompute age if we have last_resolved_at
        if last_resolved:
            try:
                last_ts = datetime.fromisoformat(
                    last_resolved.replace("Z", "+00:00"))
                computed_age = (now - last_ts).total_seconds() / 3600
                if age is not None and abs(computed_age - age) > 2:
                    checks.append(_check(
                        "FRESHNESS_AGE_MISMATCH", "WARN",
                        "Claimed age differs from recomputed age by >2h.",
                        detail=f"Claimed: {age:.1f}h, Recomputed: {computed_age:.1f}h",
                        expected=f"~{age:.1f}h", actual=f"{computed_age:.1f}h",
                        severity="MEDIUM",
                    ))
                age = computed_age
            except (ValueError, TypeError):
                pass

        if age is None:
            return {
                "status": "SKIP",
                "freshness_grade": "UNKNOWN",
                "checks": [_check("FRESHNESS_NO_DATA", "SKIP",
                                  "No freshness data in proof surface.")],
            }

        # Verify grade consistency
        expected_grade = "EXPIRED"
        if age <= threshold:
            expected_grade = "LIVE"
        elif age <= threshold * 2:
            expected_grade = "RECENT"
        elif age <= threshold * 4:
            expected_grade = "STALE"

        grade_match = grade == expected_grade
        if not grade_match and grade != "UNKNOWN":
            checks.append(_check(
                "FRESHNESS_GRADE_MISMATCH", "WARN",
                f"Claimed grade '{grade}' inconsistent with computed '{expected_grade}'.",
                expected=expected_grade, actual=grade,
                severity="MEDIUM",
            ))

        # Freshness status
        if grade in ("LIVE", "RECENT") or expected_grade in ("LIVE", "RECENT"):
            status = "PASS"
        elif grade in ("STALE",) or expected_grade in ("STALE",):
            status = "WARN"
        else:
            status = "FAIL"

        checks.append(_check(
            "FRESHNESS_GRADE", status,
            f"Proof surface freshness: {expected_grade} (age: {age:.1f}h, threshold: {threshold}h).",
            severity="HIGH" if status == "FAIL" else ("MEDIUM" if status == "WARN" else "INFO"),
        ))

        return {
            "status": status,
            "freshness_grade": expected_grade,
            "age_hours": round(age, 2),
            "staleness_threshold_hours": threshold,
            "last_resolved_at": last_resolved,
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Reputation Recomputer
# ---------------------------------------------------------------------------

class ReputationRecomputer:
    """Independently recompute reputation from resolved signals."""

    def recompute_from_proof(self, proof: Dict) -> Dict[str, Any]:
        """Recompute reputation from proof surface data."""
        checks = []
        reputation = proof.get("reputation", {})
        claimed_score = reputation.get("score")
        claimed_grade = reputation.get("grade")
        windows = proof.get("rolling_windows", [])

        # Find all-time window
        all_time = None
        for w in windows:
            if w.get("window_id") == "all_time":
                all_time = w
                break

        if not all_time:
            return {
                "status": "SKIP",
                "claimed_score": claimed_score,
                "claimed_grade": claimed_grade,
                "recomputed_score": None,
                "recomputed_grade": None,
                "score_discrepancy": None,
                "grade_match": None,
                "checks": [_check("REP_NO_WINDOWS", "SKIP",
                                  "No all-time rolling window found.")],
            }

        # Extract metrics for proof-protocol formula
        accuracy_point = all_time.get("accuracy", {}).get("point", 0.0)
        cal_slope = all_time.get("calibration_slope", 1.0)
        reliability = all_time.get("reliability", 0.0)
        n_resolved = all_time.get("n_resolved", 0)

        # Proof-protocol reputation formula
        acc_score = accuracy_point
        cal_score = max(0, 1.0 - abs(cal_slope - 1.0))
        rel_score = max(0, 1.0 - min(reliability * 100, 1.0))
        baseline = 0.5

        recomputed = (
            PROOF_REP_WEIGHTS["accuracy"] * acc_score +
            PROOF_REP_WEIGHTS["calibration"] * cal_score +
            PROOF_REP_WEIGHTS["reliability"] * rel_score +
            PROOF_REP_WEIGHTS["baseline"] * baseline
        )
        recomputed = round(recomputed, 4)
        recomputed_grade = compute_grade(recomputed)

        components = {
            "accuracy_component": round(acc_score, 4),
            "calibration_component": round(cal_score, 4),
            "reliability_component": round(rel_score, 4),
            "composite": recomputed,
        }

        # Accuracy verification
        accuracy_ci = all_time.get("accuracy", {})
        accuracy_verified = {
            "claimed_accuracy": accuracy_ci.get("point"),
            "recomputed_accuracy": accuracy_ci.get("point"),  # same source
            "discrepancy": 0.0,
            "n_signals": n_resolved,
        }

        # Check from resolved signals if available
        resolved = proof.get("resolved_signals", [])
        if resolved:
            correct = sum(1 for s in resolved if s.get("direction_correct"))
            recomp_acc = correct / len(resolved) if resolved else 0
            discrepancy = abs(recomp_acc - (accuracy_ci.get("point", 0) or 0))
            accuracy_verified = {
                "claimed_accuracy": accuracy_ci.get("point"),
                "recomputed_accuracy": round(recomp_acc, 6),
                "discrepancy": round(discrepancy, 6),
                "n_signals": len(resolved),
            }
            if discrepancy > 0.01:
                checks.append(_check(
                    "REP_ACCURACY_MISMATCH", "WARN",
                    f"Claimed accuracy differs from recomputed by {discrepancy:.4f}.",
                    expected=accuracy_ci.get("point"),
                    actual=round(recomp_acc, 6),
                    severity="HIGH" if discrepancy > 0.05 else "MEDIUM",
                ))

        # Compare with claimed
        score_discrepancy = None
        grade_match = None
        if claimed_score is not None:
            score_discrepancy = round(abs(claimed_score - recomputed), 4)
            grade_match = claimed_grade == recomputed_grade

            if score_discrepancy > 0.05:
                checks.append(_check(
                    "REP_SCORE_DISCREPANCY", "WARN",
                    f"Claimed reputation ({claimed_score:.4f}) differs from "
                    f"recomputed ({recomputed:.4f}) by {score_discrepancy:.4f}.",
                    expected=claimed_score, actual=recomputed,
                    severity="HIGH" if score_discrepancy > 0.10 else "MEDIUM",
                ))
            else:
                checks.append(_check(
                    "REP_SCORE_CONSISTENT", "PASS",
                    f"Claimed reputation ({claimed_score:.4f}) matches "
                    f"recomputed ({recomputed:.4f}) within tolerance.",
                ))

            if not grade_match:
                checks.append(_check(
                    "REP_GRADE_MISMATCH", "WARN",
                    f"Claimed grade '{claimed_grade}' != recomputed '{recomputed_grade}'.",
                    expected=claimed_grade, actual=recomputed_grade,
                    severity="HIGH",
                ))

        status = "PASS"
        for c in checks:
            if c["status"] == "FAIL":
                status = "FAIL"
                break
            if c["status"] == "WARN" and status == "PASS":
                status = "WARN"

        if not checks:
            checks.append(_check(
                "REP_RECOMPUTED", "PASS",
                f"Reputation recomputed: {recomputed:.4f} ({recomputed_grade}).",
            ))

        return {
            "status": status,
            "claimed_score": claimed_score,
            "claimed_grade": claimed_grade,
            "recomputed_score": recomputed,
            "recomputed_grade": recomputed_grade,
            "score_discrepancy": score_discrepancy,
            "grade_match": grade_match,
            "components": components,
            "accuracy_verified": accuracy_verified,
            "checks": checks,
        }

    def recompute_from_signals(self, signals: List[Dict],
                                proof: Optional[Dict] = None) -> Dict[str, Any]:
        """Recompute reputation from raw resolved signals (v2 formula)."""
        resolved = [s for s in signals if s.get("resolved") or s.get("direction_correct") is not None]
        if not resolved:
            if proof:
                return self.recompute_from_proof(proof)
            return {
                "status": "SKIP",
                "claimed_score": None, "claimed_grade": None,
                "recomputed_score": None, "recomputed_grade": None,
                "score_discrepancy": None, "grade_match": None,
                "checks": [_check("REP_NO_RESOLVED", "SKIP",
                                  "No resolved signals available.")],
            }

        outcomes = [1.0 if s.get("direction_correct") else 0.0 for s in resolved]
        confidences = [s.get("confidence", 0.5) for s in resolved]
        forecasts = confidences  # confidence = forecast probability

        acc = wilson_ci(sum(1 for o in outcomes if o > 0.5), len(outcomes))
        brier = brier_decomposition(forecasts, outcomes)
        cal_sl = calibration_slope(forecasts, outcomes)
        cw = confidence_weighted_accuracy(confidences, outcomes)
        sharp = compute_sharpness(forecasts)
        mono = check_monotonicity(confidences, outcomes)

        # v2 components
        cal_quality = max(0, 1 - brier["reliability"] * 4)
        bin_acc = max(0, min(1, (acc["point"] - 0.50) / 0.20))
        cw_acc = max(0, min(1, (cw["cw_accuracy"] - 0.50) / 0.20))
        abstention = 0.0  # Cannot compute from resolved-only
        sharp_score = max(0, min(1, sharp / 0.05))

        # Karma validation
        cum_karma = sum(karma_per_signal(c, o) for c, o in zip(confidences, outcomes))
        predicted = sum(c * (2 * c - 1) for c in confidences)
        if predicted > 0 and cum_karma > 0:
            karma_score = min(cum_karma / predicted, predicted / cum_karma) * 0.8 + 0.2
        elif cum_karma > 0:
            karma_score = 0.5
        else:
            karma_score = max(0, 0.3 - abs(cum_karma) * 2)

        mono_score = 1.0 if mono else 0.0

        composite = (
            REP_WEIGHTS["calibration_quality"] * cal_quality +
            REP_WEIGHTS["binary_accuracy"] * bin_acc +
            REP_WEIGHTS["confidence_weighted_accuracy"] * cw_acc +
            REP_WEIGHTS["abstention_discipline"] * abstention +
            REP_WEIGHTS["confidence_sharpness"] * sharp_score +
            REP_WEIGHTS["karma_validation"] * karma_score +
            REP_WEIGHTS["calibration_monotonicity"] * mono_score
        )
        composite = round(composite, 4)

        # Fall back to proof-based comparison
        result = self.recompute_from_proof(proof) if proof else {
            "status": "PASS", "claimed_score": None, "claimed_grade": None,
            "score_discrepancy": None, "grade_match": None, "checks": [],
        }

        result["recomputed_score"] = composite
        result["recomputed_grade"] = compute_grade(composite)
        result["components"] = {
            "accuracy_component": round(bin_acc, 4),
            "calibration_component": round(cal_quality, 4),
            "reliability_component": round(1 - brier["reliability"] * 4, 4),
            "cw_accuracy_component": round(cw_acc, 4),
            "sharpness_component": round(sharp_score, 4),
            "karma_component": round(karma_score, 4),
            "monotonicity_component": round(mono_score, 4),
            "composite": composite,
        }
        result["accuracy_verified"] = {
            "claimed_accuracy": result.get("accuracy_verified", {}).get("claimed_accuracy"),
            "recomputed_accuracy": acc["point"],
            "discrepancy": round(abs(acc["point"] - (result.get("accuracy_verified", {}).get("claimed_accuracy") or acc["point"])), 6),
            "n_signals": len(resolved),
        }

        return result


# ---------------------------------------------------------------------------
# Drift Verifier
# ---------------------------------------------------------------------------

class DriftVerifier:
    """Verify CUSUM drift detection state."""

    def verify(self, proof: Dict) -> Dict[str, Any]:
        drift = proof.get("drift", {})
        if not drift:
            return {
                "status": "SKIP",
                "drift_status": "UNKNOWN",
                "drift_direction": "unknown",
                "cusum_pos": 0.0,
                "cusum_neg": 0.0,
                "observations": 0,
                "checks": [_check("DRIFT_NO_DATA", "SKIP",
                                  "No drift data in proof surface.")],
            }

        drift_status = drift.get("drift_status", "UNKNOWN")
        direction = drift.get("drift_direction", "unknown")
        cusum_pos = drift.get("cusum_pos", 0.0)
        cusum_neg = drift.get("cusum_neg", 0.0)
        threshold = drift.get("threshold", 1.5)
        observations = drift.get("observations_since_reset", 0)
        run_length = drift.get("run_length", 0)
        checks = []

        # Verify status consistency with CUSUM values
        max_cusum = max(cusum_pos, cusum_neg)
        if max_cusum >= threshold:
            expected = "DEGRADED" if run_length >= 50 else "DRIFTING"
        elif max_cusum >= threshold * 0.6:
            expected = "WATCH"
        else:
            expected = "STABLE"

        if drift_status != expected and drift_status != "UNKNOWN":
            checks.append(_check(
                "DRIFT_STATUS_MISMATCH", "WARN",
                f"Claimed drift status '{drift_status}' inconsistent with "
                f"CUSUM values (expected '{expected}').",
                expected=expected, actual=drift_status,
                severity="HIGH",
            ))

        # Assess drift severity
        if drift_status in ("STABLE", "WATCH"):
            status = "PASS"
            severity = "INFO"
        elif drift_status == "DRIFTING":
            status = "WARN"
            severity = "HIGH"
        else:  # DEGRADED
            status = "FAIL"
            severity = "CRITICAL"

        checks.append(_check(
            "DRIFT_STATUS", status,
            f"Drift status: {drift_status} ({direction}). "
            f"CUSUM+ = {cusum_pos:.3f}, CUSUM- = {cusum_neg:.3f}.",
            severity=severity,
        ))

        # Direction check
        if direction == "degrading":
            checks.append(_check(
                "DRIFT_DEGRADING", "WARN",
                f"Producer accuracy is systematically degrading.",
                severity="HIGH",
            ))

        return {
            "status": status,
            "drift_status": drift_status,
            "drift_direction": direction,
            "cusum_pos": cusum_pos,
            "cusum_neg": cusum_neg,
            "observations": observations,
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Routing Auditor
# ---------------------------------------------------------------------------

class RoutingAuditor:
    """Audit routing policy compliance."""

    def audit(self, routing_config: Dict,
              signals: Optional[List[Dict]] = None) -> Dict[str, Any]:
        if not routing_config:
            return {
                "status": "SKIP",
                "total_signals_routed": 0,
                "emit_count": 0, "withhold_count": 0, "invert_count": 0,
                "filter_rate": 0.0,
                "gates_audited": [],
                "checks": [_check("ROUTING_NO_CONFIG", "SKIP",
                                  "No routing config provided.")],
            }

        checks = []
        gates = routing_config.get("gates", {})
        symbols = routing_config.get("symbols", {})
        gates_audited = []

        # Audit each gate configuration
        for gate_name in ["regime_gate", "duration_gate", "confidence_gate",
                          "voi_gate", "weak_symbol_gate"]:
            gate = gates.get(gate_name, {})
            enabled = gate.get("enabled", False)
            gate_status = "PASS"

            if gate_name == "duration_gate" and enabled:
                default_min = gate.get("default_min_days", 0)
                if default_min < 1:
                    gate_status = "WARN"
                    checks.append(_check(
                        f"ROUTING_{gate_name.upper()}_LOW", "WARN",
                        f"Duration gate default_min_days={default_min} is very low.",
                        severity="LOW",
                    ))

            if gate_name == "weak_symbol_gate" and enabled:
                for sym, sym_conf in symbols.items():
                    policy = sym_conf.get("weak_symbol_policy", "NONE")
                    if policy == "INVERT":
                        justified = sym_conf.get("inversion_justified", False)
                        p_val = sym_conf.get("inversion_p_value", 1.0)
                        if not justified:
                            checks.append(_check(
                                f"ROUTING_INVERT_UNJUSTIFIED_{sym}", "WARN",
                                f"{sym} has INVERT policy but inversion_justified=false.",
                                severity="HIGH",
                            ))
                            gate_status = "WARN"
                        elif p_val > 0.05:
                            checks.append(_check(
                                f"ROUTING_INVERT_PVALUE_{sym}", "WARN",
                                f"{sym} INVERT p-value={p_val} exceeds 0.05 threshold.",
                                severity="MEDIUM",
                            ))

            gates_audited.append({
                "gate_name": gate_name,
                "enabled": enabled,
                "pass_rate": 1.0,
                "status": gate_status,
            })

        # Weak symbol audit
        weak_symbols = {}
        inversion_justified = {}
        for sym, sym_conf in symbols.items():
            policy = sym_conf.get("weak_symbol_policy", "NONE")
            if policy != "NONE":
                weak_symbols[sym] = policy
                if policy == "INVERT":
                    inversion_justified[sym] = sym_conf.get("inversion_justified", False)

        # Route signals if provided
        emit_count = withhold_count = invert_count = 0
        if signals:
            for sig in signals:
                action = sig.get("action", "EXECUTE")
                if action == "EXECUTE":
                    emit_count += 1
                elif action == "WITHHOLD":
                    withhold_count += 1
                elif action == "INVERT":
                    invert_count += 1
            total = len(signals)
            filter_rate = withhold_count / total if total > 0 else 0.0

            if filter_rate == 0 and total > 10:
                checks.append(_check(
                    "ROUTING_ZERO_FILTER", "WARN",
                    f"No signals withheld out of {total}. "
                    f"Producer may not be applying routing policy.",
                    severity="MEDIUM",
                ))
            if filter_rate > 0.9:
                checks.append(_check(
                    "ROUTING_HIGH_FILTER", "WARN",
                    f"Filter rate {filter_rate:.0%} — over 90% of signals withheld.",
                    severity="MEDIUM",
                ))
        else:
            total = 0
            filter_rate = 0.0

        status = "PASS"
        for c in checks:
            if c["status"] == "FAIL":
                status = "FAIL"
                break
            if c["status"] == "WARN" and status == "PASS":
                status = "WARN"
        if not checks:
            checks.append(_check(
                "ROUTING_CONFIG_VALID", "PASS",
                "Routing config has valid gate structure.",
            ))

        return {
            "status": status,
            "total_signals_routed": total,
            "emit_count": emit_count,
            "withhold_count": withhold_count,
            "invert_count": invert_count,
            "filter_rate": round(filter_rate, 4),
            "gates_audited": gates_audited,
            "weak_symbol_audit": {
                "symbols_with_policy": list(weak_symbols.keys()),
                "inversion_justified": inversion_justified,
            },
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Aggregation Inspector
# ---------------------------------------------------------------------------

class AggregationInspector:
    """Inspect multi-producer aggregation context."""

    def inspect(self, registry: Optional[Dict],
                target_producer: str = "") -> Dict[str, Any]:
        if not registry:
            return {
                "status": "SKIP",
                "n_producers_in_registry": 0,
                "target_producer_rank": None,
                "target_producer_weight": None,
                "concentration_risk": {
                    "hhi": 0.0,
                    "dominant_producer": None,
                    "dominant_weight": None,
                },
                "checks": [_check("AGG_NO_REGISTRY", "SKIP",
                                  "No reputation registry provided.")],
            }

        checks = []
        producers = registry.get("producers", {})
        n = len(producers)

        # Extract scores and compute weights
        scores = {}
        for pid, pdata in producers.items():
            scores[pid] = pdata.get("reputation_score",
                                     pdata.get("score", 0.0))

        total_score = sum(scores.values())
        weights = {}
        if total_score > 0:
            weights = {pid: s / total_score for pid, s in scores.items()}
        elif n > 0:
            weights = {pid: 1.0 / n for pid in scores}

        # HHI
        hhi = sum(w ** 2 for w in weights.values()) if weights else 0.0

        # Find dominant
        dominant = max(weights.items(), key=lambda x: x[1]) if weights else (None, None)

        # Target producer rank
        rank = None
        target_weight = None
        if target_producer and target_producer in scores:
            sorted_scores = sorted(scores.items(), key=lambda x: -x[1])
            for i, (pid, _) in enumerate(sorted_scores):
                if pid == target_producer:
                    rank = i + 1
                    break
            target_weight = weights.get(target_producer)

        # Concentration risk
        if hhi > 0.5:
            checks.append(_check(
                "AGG_HIGH_CONCENTRATION", "WARN",
                f"HHI={hhi:.3f} indicates high producer concentration.",
                severity="HIGH",
            ))
        if dominant[1] is not None and dominant[1] > 0.6:
            checks.append(_check(
                "AGG_DOMINANT_PRODUCER", "WARN",
                f"Producer '{dominant[0]}' has {dominant[1]:.0%} of total weight.",
                severity="HIGH",
            ))
        if n < 3:
            checks.append(_check(
                "AGG_FEW_PRODUCERS", "WARN",
                f"Only {n} producers in registry. Aggregation unreliable with <3.",
                severity="MEDIUM",
            ))

        status = "PASS"
        for c in checks:
            if c["status"] in ("FAIL", "WARN"):
                status = "WARN"
                break
        if not checks:
            checks.append(_check("AGG_INSPECTED", "PASS",
                                 f"Registry has {n} producers. HHI={hhi:.3f}."))

        return {
            "status": status,
            "n_producers_in_registry": n,
            "target_producer_rank": rank,
            "target_producer_weight": round(target_weight, 4) if target_weight else None,
            "concentration_risk": {
                "hhi": round(hhi, 4),
                "dominant_producer": dominant[0],
                "dominant_weight": round(dominant[1], 4) if dominant[1] else None,
            },
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Trust Model
# ---------------------------------------------------------------------------

class TrustModel:
    """Multi-dimensional trust scoring combining all audit dimensions."""

    def __init__(self, policy: str = "moderate"):
        self.policy = policy
        self.thresholds = TRUST_POLICIES.get(policy, TRUST_POLICIES["moderate"])

    def compute(self, schema: Dict, freshness: Dict, drift: Dict,
                reputation: Dict, proof: Dict,
                routing: Dict, aggregation: Dict) -> Dict[str, Any]:
        """Compute composite trust score from audit results."""
        n_resolved = 0
        windows = proof.get("rolling_windows", [])
        for w in windows:
            if w.get("window_id") == "all_time":
                n_resolved = w.get("n_resolved", 0)
                break

        cold_start = n_resolved < COLD_START_THRESHOLD

        # Dimension 1: Schema compliance (binary gate)
        schema_score = 1.0 if schema.get("overall_status") == "PASS" else 0.0

        # Dimension 2: Freshness
        fg = freshness.get("freshness_grade", "UNKNOWN")
        freshness_map = {"LIVE": 1.0, "RECENT": 0.75, "STALE": 0.25, "EXPIRED": 0.0}
        freshness_score = freshness_map.get(fg, 0.0)

        # Dimension 3: Drift health
        ds = drift.get("drift_status", "UNKNOWN")
        drift_map = {"STABLE": 1.0, "WATCH": 0.75, "DRIFTING": 0.25, "DEGRADED": 0.0}
        drift_score = drift_map.get(ds, 0.5)

        # Dimension 4: Reputation consistency
        disc = reputation.get("score_discrepancy")
        if disc is not None:
            rep_score = max(0, 1.0 - disc * 4)  # 0.25 discrepancy → 0.0
        else:
            # No claimed score to compare — use recomputed directly
            recomp = reputation.get("recomputed_score")
            rep_score = recomp if recomp is not None else 0.5

        # Dimension 5: Signal volume credibility
        vol_score = min(1.0, n_resolved / 500) if n_resolved > 0 else 0.0

        # Dimension 6: Calibration quality
        cal_slope_val = 1.0
        for w in windows:
            if w.get("window_id") == "all_time":
                cal_slope_val = w.get("calibration_slope", 1.0)
                break
        cal_score = max(0, 1.0 - abs(cal_slope_val - 1.0))

        # Dimension 7: Routing discipline
        routing_status = routing.get("status", "SKIP")
        if routing_status == "PASS":
            routing_score = 1.0
        elif routing_status == "WARN":
            routing_score = 0.6
        elif routing_status == "SKIP":
            routing_score = 0.5  # Neutral — no config provided
        else:
            routing_score = 0.2

        # Weighted composite
        components = {
            "schema_compliance": {
                "score": round(schema_score, 4),
                "weight": TRUST_WEIGHTS["schema_compliance"],
                "weighted": round(schema_score * TRUST_WEIGHTS["schema_compliance"], 4),
            },
            "freshness": {
                "score": round(freshness_score, 4),
                "weight": TRUST_WEIGHTS["freshness"],
                "weighted": round(freshness_score * TRUST_WEIGHTS["freshness"], 4),
            },
            "drift_health": {
                "score": round(drift_score, 4),
                "weight": TRUST_WEIGHTS["drift_health"],
                "weighted": round(drift_score * TRUST_WEIGHTS["drift_health"], 4),
            },
            "reputation_consistency": {
                "score": round(rep_score, 4),
                "weight": TRUST_WEIGHTS["reputation_consistency"],
                "weighted": round(rep_score * TRUST_WEIGHTS["reputation_consistency"], 4),
            },
            "signal_volume": {
                "score": round(vol_score, 4),
                "weight": TRUST_WEIGHTS["signal_volume"],
                "weighted": round(vol_score * TRUST_WEIGHTS["signal_volume"], 4),
            },
            "calibration_quality": {
                "score": round(cal_score, 4),
                "weight": TRUST_WEIGHTS["calibration_quality"],
                "weighted": round(cal_score * TRUST_WEIGHTS["calibration_quality"], 4),
            },
            "routing_discipline": {
                "score": round(routing_score, 4),
                "weight": TRUST_WEIGHTS["routing_discipline"],
                "weighted": round(routing_score * TRUST_WEIGHTS["routing_discipline"], 4),
            },
        }

        composite = sum(c["weighted"] for c in components.values())
        composite = round(composite, 4)
        grade = compute_grade(composite)

        # Verdict — hard gates override composite score
        has_schema_failure = schema_score == 0.0
        has_degraded_drift = drift.get("drift_status") == "DEGRADED"
        has_critical_gate = has_schema_failure or has_degraded_drift

        if cold_start and not has_critical_gate:
            verdict = "INSUFFICIENT_EVIDENCE"
        elif has_critical_gate or composite < self.thresholds["caution"]:
            verdict = "DO_NOT_TRUST"
        elif composite >= self.thresholds["trust"]:
            verdict = "TRUST"
        else:
            verdict = "TRUST_WITH_CAUTION"

        return {
            "score": composite,
            "grade": grade,
            "verdict": verdict,
            "components": components,
            "cold_start": cold_start,
            "policy": self.policy,
        }


# ---------------------------------------------------------------------------
# Findings Generator
# ---------------------------------------------------------------------------

class FindingsGenerator:
    """Generate actionable findings from audit results."""

    def generate(self, schema: Dict, freshness: Dict, reputation: Dict,
                 drift: Dict, routing: Dict, aggregation: Dict,
                 trust: Dict) -> List[Dict]:
        findings = []

        # Schema findings
        if schema.get("overall_status") == "FAIL":
            signal_schema = schema.get("signal_schema", {})
            proof_schema = schema.get("proof_surface", {})
            if signal_schema.get("status") == "FAIL":
                findings.append(_finding(
                    "F001", "CRITICAL", "SCHEMA",
                    "Signal schema validation failed",
                    f"{signal_schema.get('invalid_signals', 0)} signals failed "
                    f"schema validation. Common errors: "
                    f"{', '.join(signal_schema.get('common_errors', [])[:3])}",
                    "Reject signals that fail schema validation. "
                    "Contact producer about schema compliance.",
                ))
            if proof_schema.get("status") == "FAIL":
                findings.append(_finding(
                    "F002", "CRITICAL", "SCHEMA",
                    "Proof surface schema validation failed",
                    f"{proof_schema.get('n_schema_errors', 0)} schema errors in proof surface.",
                    "Proof surface cannot be trusted. Request corrected artifact.",
                ))

        # Freshness findings
        fg = freshness.get("freshness_grade", "UNKNOWN")
        if fg == "EXPIRED":
            findings.append(_finding(
                "F010", "HIGH", "FRESHNESS",
                "Proof surface expired",
                f"Proof surface is {freshness.get('age_hours', 0):.0f}h old. "
                f"Threshold: {freshness.get('staleness_threshold_hours', 24)}h.",
                "Do not trust metrics. Request updated proof surface from producer.",
                evidence={"age_hours": freshness.get("age_hours")},
            ))
        elif fg == "STALE":
            findings.append(_finding(
                "F011", "MEDIUM", "FRESHNESS",
                "Proof surface stale",
                f"Proof surface age ({freshness.get('age_hours', 0):.0f}h) exceeds "
                f"2x staleness threshold.",
                "Metrics may be outdated. Consider requesting refresh.",
            ))

        # Reputation findings
        disc = reputation.get("score_discrepancy")
        if disc is not None and disc > 0.10:
            findings.append(_finding(
                "F020", "HIGH", "REPUTATION",
                "Reputation score discrepancy",
                f"Claimed score ({reputation.get('claimed_score'):.4f}) differs from "
                f"recomputed ({reputation.get('recomputed_score'):.4f}) by {disc:.4f}.",
                "Producer may be using non-standard reputation formula. "
                "Use recomputed score for trust decisions.",
                evidence={"claimed": reputation.get("claimed_score"),
                          "recomputed": reputation.get("recomputed_score")},
            ))
        if reputation.get("grade_match") is False:
            findings.append(_finding(
                "F021", "MEDIUM", "REPUTATION",
                "Reputation grade mismatch",
                f"Claimed grade '{reputation.get('claimed_grade')}' does not match "
                f"recomputed grade '{reputation.get('recomputed_grade')}'.",
                "Use recomputed grade. Discrepancy may indicate formula version mismatch.",
            ))

        # Drift findings
        ds = drift.get("drift_status", "UNKNOWN")
        if ds == "DEGRADED":
            findings.append(_finding(
                "F030", "CRITICAL", "DRIFT",
                "Producer accuracy is DEGRADED",
                f"CUSUM drift detector shows sustained accuracy degradation. "
                f"Direction: {drift.get('drift_direction')}. "
                f"CUSUM- = {drift.get('cusum_neg', 0):.3f}.",
                "Stop consuming signals until drift resolves. "
                "Monitor proof surface for recovery to STABLE.",
            ))
        elif ds == "DRIFTING":
            findings.append(_finding(
                "F031", "HIGH", "DRIFT",
                "Producer accuracy is DRIFTING",
                f"CUSUM exceeded threshold. Direction: {drift.get('drift_direction')}.",
                "Reduce signal weight or wait for stabilization.",
            ))

        # Routing findings
        if routing.get("status") == "SKIP":
            findings.append(_finding(
                "F040", "LOW", "ROUTING",
                "No routing config available for audit",
                "Producer did not provide routing configuration.",
                "Request routing config for full transparency audit.",
            ))
        weak_audit = routing.get("weak_symbol_audit", {})
        ij = weak_audit.get("inversion_justified", {})
        for sym, justified in ij.items():
            if not justified:
                findings.append(_finding(
                    f"F041_{sym}", "HIGH", "ROUTING",
                    f"{sym} INVERT policy not statistically justified",
                    f"{sym} has INVERT routing but inversion_justified=false.",
                    f"Do not trust inverted {sym} signals. "
                    f"Require p-value < 0.05 for inversion.",
                ))

        # Trust findings
        if trust.get("cold_start"):
            findings.append(_finding(
                "F050", "MEDIUM", "TRUST",
                "Insufficient evidence for reliable trust assessment",
                f"Producer has fewer than {COLD_START_THRESHOLD} resolved signals.",
                "Trust assessment is preliminary. Accumulate more evidence.",
            ))

        verdict = trust.get("verdict", "")
        if verdict == "DO_NOT_TRUST":
            findings.append(_finding(
                "F051", "CRITICAL", "TRUST",
                "Trust assessment: DO NOT TRUST",
                f"Composite trust score {trust.get('score', 0):.4f} "
                f"({trust.get('grade', 'F')}) is below threshold.",
                "Do not consume this producer's signals without further investigation.",
            ))

        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        findings.sort(key=lambda f: severity_order.get(f["severity"], 5))

        return findings


# ---------------------------------------------------------------------------
# Limitations Detector
# ---------------------------------------------------------------------------

class LimitationsDetector:
    """Detect limitations of the audit itself."""

    def detect(self, schema: Dict, freshness: Dict, reputation: Dict,
               drift: Dict, routing: Dict, aggregation: Dict,
               signals: Optional[List[Dict]], proof: Optional[Dict]) -> List[Dict]:
        limitations = []

        # Missing artifacts
        missing = []
        if not signals:
            missing.append("signal_log")
        if not proof:
            missing.append("proof_surface")
        if routing.get("status") == "SKIP":
            missing.append("routing_config")
        if aggregation.get("status") == "SKIP":
            missing.append("reputation_registry")
        if missing:
            limitations.append({
                "id": "INCOMPLETE_ARTIFACTS",
                "description": f"Missing artifacts: {', '.join(missing)}. "
                               f"Audit scope limited.",
                "bias_direction": "OVERSTATED_TRUST",
                "bias_magnitude": f"{len(missing)} of 4 artifacts missing. "
                                  f"Trust score may be higher than warranted.",
            })

        # No resolved signals for independent verification
        resolved = []
        if proof:
            resolved = proof.get("resolved_signals", [])
        if not resolved and signals:
            resolved = [s for s in signals if s.get("resolved")]
        if not resolved:
            limitations.append({
                "id": "NO_RESOLVED_SIGNALS",
                "description": "No resolved signals available for independent "
                               "accuracy recomputation.",
                "bias_direction": "INDETERMINATE",
                "bias_magnitude": "Cannot verify claimed accuracy. "
                                  "Reputation recomputation uses claimed metrics.",
            })

        # Cold start
        n_resolved = len(resolved)
        if proof:
            for w in proof.get("rolling_windows", []):
                if w.get("window_id") == "all_time":
                    n_resolved = max(n_resolved, w.get("n_resolved", 0))
        if n_resolved < COLD_START_THRESHOLD:
            limitations.append({
                "id": "COLD_START",
                "description": f"Only {n_resolved} resolved signals. "
                               f"Minimum {COLD_START_THRESHOLD} recommended.",
                "bias_direction": "INDETERMINATE",
                "bias_magnitude": "Trust assessment is preliminary. "
                                  "Wide confidence intervals on all metrics.",
            })

        # Schema validation not possible
        try:
            import jsonschema  # noqa: F401
        except ImportError:
            limitations.append({
                "id": "NO_JSONSCHEMA",
                "description": "jsonschema library not installed. "
                               "Schema validation was structural only.",
                "bias_direction": "OVERSTATED_TRUST",
                "bias_magnitude": "Schema compliance check is weaker "
                                  "without full JSON Schema validation.",
            })

        # Single-surface audit (no evolution)
        limitations.append({
            "id": "SINGLE_SNAPSHOT",
            "description": "Audit is based on a single proof surface snapshot. "
                           "No evolution trajectory available.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "Cannot assess whether metrics are improving or degrading. "
                              "Use pf-lifecycle-pipeline evolution_report.py for trend analysis.",
        })

        return limitations


# ---------------------------------------------------------------------------
# Main Audit Engine
# ---------------------------------------------------------------------------

class AuditEngine:
    """Complete consumer audit engine for signal producer evaluation."""

    def __init__(self, trust_policy: str = "moderate",
                 auditor: str = "anonymous"):
        self.trust_policy = trust_policy
        self.auditor = auditor
        self.schema_auditor = SchemaComplianceAuditor()
        self.freshness_verifier = FreshnessVerifier()
        self.reputation_recomputer = ReputationRecomputer()
        self.drift_verifier = DriftVerifier()
        self.routing_auditor = RoutingAuditor()
        self.aggregation_inspector = AggregationInspector()
        self.trust_model = TrustModel(policy=trust_policy)
        self.findings_generator = FindingsGenerator()
        self.limitations_detector = LimitationsDetector()

    def audit(self, proof: Optional[Dict] = None,
              signals: Optional[List[Dict]] = None,
              routing_config: Optional[Dict] = None,
              registry: Optional[Dict] = None,
              producer_id: str = "",
              now: Optional[datetime] = None) -> Dict[str, Any]:
        """Run complete audit and return structured report."""
        if now is None:
            now = datetime.now(timezone.utc)

        # Auto-detect producer_id
        if not producer_id and proof:
            producer_id = proof.get("meta", {}).get("producer_id", "unknown")

        # 1. Schema compliance
        signal_schema = self.schema_auditor.audit_signals(signals or [])
        proof_schema = (self.schema_auditor.audit_proof_surface(proof)
                       if proof else {"status": "SKIP", "checks": []})
        routing_schema = (self.schema_auditor.audit_routing_config(routing_config)
                         if routing_config
                         else {"status": "SKIP", "checks": []})

        # Overall schema status
        statuses = [signal_schema["status"], proof_schema["status"],
                    routing_schema["status"]]
        non_skip = [s for s in statuses if s != "SKIP"]
        if not non_skip:
            overall_schema_status = "SKIP"
        elif "FAIL" in non_skip:
            overall_schema_status = "FAIL"
        elif "WARN" in non_skip:
            overall_schema_status = "WARN"
        else:
            overall_schema_status = "PASS"

        schema_compliance = {
            "signal_schema": signal_schema,
            "proof_surface": proof_schema,
            "routing_config": routing_schema,
            "overall_status": overall_schema_status,
        }

        # 2. Freshness verification
        freshness = (self.freshness_verifier.verify(proof, now=now)
                    if proof else {
                        "status": "SKIP",
                        "freshness_grade": "UNKNOWN",
                        "checks": [],
                    })

        # 3. Reputation recomputation
        if signals and any(s.get("resolved") or s.get("direction_correct") is not None
                          for s in signals):
            reputation = self.reputation_recomputer.recompute_from_signals(
                signals, proof)
        elif proof:
            reputation = self.reputation_recomputer.recompute_from_proof(proof)
        else:
            reputation = {
                "status": "SKIP", "claimed_score": None, "claimed_grade": None,
                "recomputed_score": None, "recomputed_grade": None,
                "score_discrepancy": None, "grade_match": None, "checks": [],
            }

        # 4. Drift verification
        drift = (self.drift_verifier.verify(proof)
                if proof else {
                    "status": "SKIP", "drift_status": "UNKNOWN",
                    "drift_direction": "unknown", "cusum_pos": 0.0,
                    "cusum_neg": 0.0, "observations": 0, "checks": [],
                })

        # 5. Routing audit
        routing = self.routing_auditor.audit(routing_config or {}, signals)

        # 6. Aggregation inspection
        aggregation = self.aggregation_inspector.inspect(registry, producer_id)

        # 7. Trust grade
        trust = self.trust_model.compute(
            schema_compliance, freshness, drift,
            reputation, proof or {}, routing, aggregation)

        # 8. Findings
        findings = self.findings_generator.generate(
            schema_compliance, freshness, reputation,
            drift, routing, aggregation, trust)

        # 9. Limitations
        limitations = self.limitations_detector.detect(
            schema_compliance, freshness, reputation,
            drift, routing, aggregation, signals, proof)

        # 10. Summary
        all_checks = []
        for section in [schema_compliance.get("signal_schema", {}),
                       schema_compliance.get("proof_surface", {}),
                       schema_compliance.get("routing_config", {}),
                       freshness, reputation, drift, routing, aggregation]:
            all_checks.extend(section.get("checks", []))

        passed = sum(1 for c in all_checks if c.get("status") == "PASS")
        failed = sum(1 for c in all_checks if c.get("status") == "FAIL")
        warnings = sum(1 for c in all_checks if c.get("status") == "WARN")
        skipped = sum(1 for c in all_checks if c.get("status") == "SKIP")

        critical_findings = sum(1 for f in findings if f["severity"] == "CRITICAL")
        high_findings = sum(1 for f in findings if f["severity"] == "HIGH")

        summary = {
            "total_checks": len(all_checks),
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "skipped": skipped,
            "total_findings": len(findings),
            "critical_findings": critical_findings,
            "high_findings": high_findings,
        }

        # Build report
        report = {
            "meta": {
                "audit_version": AUDIT_VERSION,
                "generated_at": now.isoformat(),
                "producer_id": producer_id,
                "auditor": self.auditor,
                "artifacts_provided": {
                    "signal_log": signals is not None and len(signals or []) > 0,
                    "proof_surface": proof is not None,
                    "routing_config": routing_config is not None,
                    "reputation_registry": registry is not None,
                },
                "companion_versions": {
                    "signal_schema": SIGNAL_SCHEMA_VERSION,
                    "resolution_protocol": RESOLUTION_PROTOCOL_VERSION,
                    "routing_protocol": ROUTING_PROTOCOL_VERSION,
                    "aggregation_protocol": AGGREGATION_PROTOCOL_VERSION,
                    "proof_protocol": PROOF_PROTOCOL_VERSION,
                    "lifecycle_pipeline": LIFECYCLE_VERSION,
                },
            },
            "schema_compliance": schema_compliance,
            "freshness_verification": freshness,
            "reputation_recomputation": reputation,
            "drift_verification": drift,
            "routing_audit": routing,
            "aggregation_inspection": aggregation,
            "trust_grade": trust,
            "findings": findings,
            "summary": summary,
            "limitations": limitations,
        }

        return report


# ---------------------------------------------------------------------------
# Schema Validation
# ---------------------------------------------------------------------------

def validate_audit_report(report: Dict) -> List[str]:
    """Validate an audit report against audit_protocol.json."""
    schema_path = os.path.join(os.path.dirname(__file__), "audit_protocol.json")
    if not os.path.exists(schema_path):
        return ["audit_protocol.json not found"]
    try:
        with open(schema_path) as f:
            schema = json.load(f)
        return _validate_json_schema(report, schema)
    except Exception as e:
        return [str(e)]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Consumer Audit & Trust Verification Toolkit — "
                    "audit any Post Fiat signal producer."
    )
    parser.add_argument("--proof", "-p", default=None,
                        help="Path to producer's proof surface JSON")
    parser.add_argument("--signals", "-s", default=None,
                        help="Path to producer's signal log JSON")
    parser.add_argument("--routing", "-r", default=None,
                        help="Path to routing config JSON")
    parser.add_argument("--registry", default=None,
                        help="Path to reputation registry JSON")
    parser.add_argument("--producer-id", default="",
                        help="Producer identifier (auto-detected from proof)")
    parser.add_argument("--auditor", default="anonymous",
                        help="Auditor identity")
    parser.add_argument("--policy", default="moderate",
                        choices=["conservative", "moderate", "permissive"],
                        help="Trust policy (default: moderate)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output audit report to file")
    parser.add_argument("--json", action="store_true",
                        help="Output JSON to stdout")
    parser.add_argument("--validate", action="store_true",
                        help="Validate output against audit_protocol.json")

    args = parser.parse_args()

    if not any([args.proof, args.signals]):
        parser.error("At least --proof or --signals is required.")

    # Load artifacts
    proof = None
    if args.proof:
        with open(args.proof) as f:
            proof = json.load(f)

    signals = None
    if args.signals:
        with open(args.signals) as f:
            data = json.load(f)
        if isinstance(data, list):
            signals = data
        elif "runs" in data:
            signals = []
            for run in data["runs"]:
                signals.extend(run.get("signals", []))
        elif "resolved_signals" in data:
            signals = data["resolved_signals"]
        else:
            signals = data.get("signals", [data])

    routing_config = None
    if args.routing:
        with open(args.routing) as f:
            routing_config = json.load(f)

    registry = None
    if args.registry:
        with open(args.registry) as f:
            registry = json.load(f)

    # Run audit
    engine = AuditEngine(
        trust_policy=args.policy,
        auditor=args.auditor,
    )
    report = engine.audit(
        proof=proof,
        signals=signals,
        routing_config=routing_config,
        registry=registry,
        producer_id=args.producer_id,
    )

    # Validate
    if args.validate:
        errors = validate_audit_report(report)
        if errors:
            print("AUDIT SCHEMA VALIDATION FAILED:", file=sys.stderr)
            for e in errors[:20]:
                print(f"  {e}", file=sys.stderr)
            sys.exit(1)
        else:
            print("AUDIT SCHEMA VALIDATION: PASS", file=sys.stderr)

    # Output
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"Audit report written to {args.output}", file=sys.stderr)

    if args.json or not args.output:
        print(json.dumps(report, indent=2, default=str))

    if not args.json and not args.output:
        # Summary to stderr
        trust = report["trust_grade"]
        summary = report["summary"]
        print(f"\n{'='*60}", file=sys.stderr)
        print(f"CONSUMER AUDIT REPORT — {report['meta']['producer_id']}",
              file=sys.stderr)
        print(f"{'='*60}", file=sys.stderr)
        print(f"  Trust Score: {trust['score']:.4f} ({trust['grade']})",
              file=sys.stderr)
        print(f"  Verdict: {trust['verdict']}", file=sys.stderr)
        print(f"  Checks: {summary['passed']} passed, "
              f"{summary['failed']} failed, "
              f"{summary['warnings']} warnings, "
              f"{summary['skipped']} skipped", file=sys.stderr)
        print(f"  Findings: {summary['total_findings']} total, "
              f"{summary['critical_findings']} critical, "
              f"{summary['high_findings']} high", file=sys.stderr)
        if report["findings"]:
            print(f"\nTop findings:", file=sys.stderr)
            for f in report["findings"][:5]:
                print(f"  [{f['severity']}] {f['title']}", file=sys.stderr)
        print(f"{'='*60}", file=sys.stderr)


if __name__ == "__main__":
    main()
