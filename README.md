# pf-consumer-audit

Consumer-side audit and trust verification toolkit for the Post Fiat signal ecosystem.

Given a producer's published artifacts (proof surface, signal log, routing config, reputation registry), this toolkit independently validates schema compliance, recomputes reputation scores, verifies freshness and drift status, audits routing decisions, inspects aggregation weights, and assigns a composite trust grade with actionable findings.

This is the **consumer's independent verification layer** — it ties together all six companion protocol repos into a single audit pipeline that any downstream system can run before consuming signals.

## Companion Repos

This toolkit validates producer artifacts against schemas defined in six companion repos:

| Repo | What it defines | What this toolkit audits |
|------|----------------|------------------------|
| [pf-signal-schema](https://github.com/sendoeth/pf-signal-schema) | Canonical signal format (symbol, direction, confidence, duration) | Signal log schema compliance |
| [pf-resolution-protocol](https://github.com/sendoeth/pf-resolution-protocol) | How signals resolve against price data, reputation formula | Reputation score recomputation accuracy |
| [pf-proof-protocol](https://github.com/sendoeth/pf-proof-protocol) | Proof surface structure (freshness, drift, rolling windows) | Proof freshness, drift status, schema keys |
| [pf-routing-protocol](https://github.com/sendoeth/pf-routing-protocol) | Routing gates (regime, duration, confidence, VOI, weak symbol) | Gate structure, filter rates, inversion justification |
| [pf-aggregation-protocol](https://github.com/sendoeth/pf-aggregation-protocol) | Multi-producer weighting and concentration risk | HHI, dominant weight, producer ranking |
| [pf-lifecycle-pipeline](https://github.com/sendoeth/pf-lifecycle-pipeline) | Live resolution pipeline with CUSUM drift detection | Drift status consistency, CUSUM value plausibility |

## Installation

```bash
git clone https://github.com/sendoeth/pf-consumer-audit.git
cd pf-consumer-audit
pip install jsonschema   # only dependency
```

## Quick Start

Audit a producer using their proof surface:

```bash
python3 audit_producer.py --proof proof_surface.json --json
```

Full audit with all artifacts:

```bash
python3 audit_producer.py \
  --proof proof_surface.json \
  --signals signal_log.json \
  --routing routing_config.json \
  --registry reputation_registry.json \
  --policy moderate \
  --validate \
  --json \
  -o audit_report.json
```

## CLI Reference

| Flag | Description |
|------|-------------|
| `--proof PATH` | Path to producer's proof surface JSON |
| `--signals PATH` | Path to producer's signal log JSON (array of signals) |
| `--routing PATH` | Path to producer's routing config JSON |
| `--registry PATH` | Path to reputation registry JSON (multi-producer) |
| `--producer-id ID` | Producer ID to look up in registry (default: auto-detect) |
| `--policy POLICY` | Trust policy: `conservative`, `moderate` (default), `permissive` |
| `--validate` | Validate output against audit_protocol.json schema |
| `--json` | Print JSON to stdout |
| `-o PATH` | Write audit report to file |

## Trust Model

The trust grade is a 7-dimension weighted composite:

| Component | Weight | Source |
|-----------|--------|--------|
| Schema compliance | 0.15 | Signal + proof + routing schema validation |
| Freshness | 0.15 | Proof surface age vs staleness threshold |
| Drift health | 0.15 | CUSUM drift status (STABLE/DRIFTING/DEGRADED) |
| Reputation consistency | 0.20 | Claimed vs recomputed reputation score |
| Signal volume | 0.10 | Number of resolved signals (cold start detection) |
| Calibration quality | 0.15 | Calibration component from reputation formula |
| Routing discipline | 0.10 | Gate structure, filter rates, inversion justification |

### Trust Verdicts

| Verdict | Meaning |
|---------|---------|
| `TRUST` | Composite score >= trust threshold, no critical gates triggered |
| `TRUST_WITH_CAUTION` | Score >= caution threshold but below trust threshold |
| `INSUFFICIENT_EVIDENCE` | Cold start (< 100 resolved signals), no critical gates |
| `DO_NOT_TRUST` | Score below caution threshold OR critical gate triggered |

### Hard Gates

Two conditions force `DO_NOT_TRUST` regardless of composite score:
- **Schema failure**: Any artifact fails schema validation (score = 0)
- **DEGRADED drift**: CUSUM drift detector shows sustained accuracy degradation

### Trust Policies

| Policy | Trust threshold | Caution threshold |
|--------|----------------|-------------------|
| Conservative | 0.70 | 0.55 |
| Moderate | 0.65 | 0.50 |
| Permissive | 0.55 | 0.40 |

## Audit Report Structure

The output follows `audit_protocol.json` (JSON Schema draft 2020-12):

```
audit_report
├── meta                      # Version, timestamps, artifacts provided
├── schema_compliance         # Per-artifact validation results
│   ├── signal_schema         # Signal log checks
│   ├── proof_surface         # Proof surface key + schema checks
│   ├── routing_config        # Routing gate structure checks
│   └── overall_status        # Aggregate PASS/FAIL
├── freshness_verification    # Age, grade, staleness threshold
├── reputation_recomputation  # Claimed vs recomputed scores
│   ├── components            # accuracy, calibration, reliability
│   └── accuracy_verified     # Independent accuracy recomputation
├── drift_verification        # CUSUM status, direction, values
├── routing_audit             # Gate audit, filter rate, weak symbols
├── aggregation_inspection    # HHI, concentration risk, producer rank
├── trust_grade               # 7-component composite, verdict, policy
├── findings                  # Severity-sorted actionable findings
├── summary                   # Check counts (pass/fail/warn/skip)
└── limitations               # Bias direction + magnitude per limitation
```

## Consumer Onboarding Walkthrough

### Step 1: Get the producer's proof surface

Every compliant producer publishes a `proof_surface.json` in their public repo (or serves it via API). This is the minimum artifact needed for an audit.

```bash
# Example: fetch from a producer's public repo
curl -sL https://raw.githubusercontent.com/sendoeth/post-fiat-signals/main/proof_surface.json \
  -o proof_surface.json
```

### Step 2: Run a basic audit

```bash
python3 audit_producer.py --proof proof_surface.json --json
```

This checks: schema compliance, freshness, drift status, reputation consistency, and assigns a trust grade. You get a structured JSON report with per-check PASS/FAIL/WARN/SKIP status.

### Step 3: Read the verdict

```bash
python3 audit_producer.py --proof proof_surface.json --json | python3 -c "
import sys, json
r = json.load(sys.stdin)
print(f'Trust: {r[\"trust_grade\"][\"grade\"]} ({r[\"trust_grade\"][\"score\"]:.3f})')
print(f'Verdict: {r[\"trust_grade\"][\"verdict\"]}')
print(f'Findings: {r[\"summary\"][\"total_findings\"]} ({r[\"summary\"][\"critical_findings\"]} critical)')
for f in r['findings']:
    print(f'  [{f[\"severity\"]}] {f[\"title\"]}')
"
```

### Step 4: Request additional artifacts for deeper audit

A proof-surface-only audit has limitations (see `limitations` field in output). For a full audit, request:

| Artifact | What it adds |
|----------|-------------|
| Signal log | Independent accuracy recomputation from resolved signals |
| Routing config | Gate structure audit, filter rate analysis, weak symbol verification |
| Reputation registry | Multi-producer concentration risk, producer ranking |

```bash
# Full audit with all artifacts
python3 audit_producer.py \
  --proof proof_surface.json \
  --signals signal_log.json \
  --routing routing_config.json \
  --registry reputation_registry.json \
  --validate \
  -o full_audit.json
```

### Step 5: Automate with cron

```bash
# Run audit every hour, alert on DO_NOT_TRUST
*/60 * * * * python3 /path/to/audit_producer.py \
  --proof /path/to/proof_surface.json \
  --json -o /path/to/latest_audit.json \
  && python3 -c "
import json
r = json.load(open('/path/to/latest_audit.json'))
if r['trust_grade']['verdict'] == 'DO_NOT_TRUST':
    print('ALERT: Producer trust degraded')
    # trigger your alert pipeline here
"
```

### Step 6: Integrate programmatically

```python
from audit_producer import AuditEngine
import json

# Load artifacts
proof = json.load(open("proof_surface.json"))
routing = json.load(open("routing_config.json"))

# Run audit
engine = AuditEngine()
report = engine.run_audit(
    proof_surface=proof,
    routing_config=routing,
    policy="moderate"
)

# Decision logic
if report["trust_grade"]["verdict"] == "TRUST":
    # consume signals normally
    pass
elif report["trust_grade"]["verdict"] == "TRUST_WITH_CAUTION":
    # reduce position sizing, increase monitoring
    pass
else:
    # stop consuming, alert
    pass
```

## Example Audits

### Clean Producer (`example_audit/clean_producer.json`)

- Trust: **A (0.9305)** — TRUST
- Schema: PASS (proof surface validates)
- Freshness: LIVE (0.5h age)
- Drift: STABLE
- Reputation: B (0.6688), consistent
- 1 finding: LOW — no routing config provided
- 3 limitations (incomplete artifacts, no resolved signals, single snapshot)

### Degraded Producer (`example_audit/degraded_producer.json`)

- Trust: **B (0.7518)** — DO_NOT_TRUST (hard gate: DEGRADED drift)
- Schema: PASS
- Freshness: LIVE (23.7h age)
- Drift: **DEGRADED** (CUSUM- = 99.159, sustained accuracy decline)
- Reputation: D (0.489), consistent
- 2 findings: CRITICAL drift degradation + CRITICAL trust DO_NOT_TRUST
- 2 limitations (incomplete artifacts, single snapshot)

The degraded producer demonstrates the hard gate mechanism: despite a composite score of 0.7518 (B grade), the DEGRADED drift status forces a DO_NOT_TRUST verdict.

## Reputation Recomputation

The toolkit independently recomputes reputation scores using two formula variants:

**Proof-protocol formula** (used when proof surface provides component scores):
```
score = 0.35 * accuracy + 0.20 * calibration + 0.20 * reliability + 0.25 * baseline
```

**Resolution-protocol v2 formula** (used when resolved signals are available):
```
score = 0.20 * calibration_quality + 0.15 * binary_accuracy + 0.20 * cw_accuracy
      + 0.10 * abstention + 0.10 * sharpness + 0.10 * karma + 0.15 * monotonicity
```

If the claimed score diverges from the recomputed score beyond tolerance (default 0.02), the audit flags a `FAIL` with the exact discrepancy.

## Findings

Findings are severity-sorted actionable items:

| Severity | Examples |
|----------|----------|
| CRITICAL | DEGRADED drift, DO_NOT_TRUST verdict, schema failure |
| HIGH | Reputation discrepancy > tolerance, DRIFTING drift status |
| MEDIUM | Stale proof surface, high routing filter rate |
| LOW | Missing optional artifacts, cold start |
| INFO | Informational notes |

Each finding includes: `finding_id`, `severity`, `category`, `title`, `description`, `recommendation`.

## Limitations

Every audit report includes a `limitations` section with honest bias disclosure:

- **INCOMPLETE_ARTIFACTS**: Lists which artifacts are missing and how this biases the trust score (direction: OVERSTATED_TRUST)
- **NO_RESOLVED_SIGNALS**: Cannot independently verify claimed accuracy (direction: INDETERMINATE)
- **SINGLE_SNAPSHOT**: No evolution trajectory available (direction: INDETERMINATE)
- **COLD_START**: Fewer than 100 resolved signals (direction: OVERSTATED_TRUST)

## Tests

```bash
python3 -m pytest tests/ -v
```

105 tests across 26 test classes covering:
- Math utilities (Wilson CI, Brier score, calibration slope, karma, sharpness, monotonicity)
- Schema compliance validation for all companion repo formats
- Proof freshness threshold enforcement
- Reputation recomputation accuracy against known inputs
- Drift verification edge cases
- Routing audit (missing config, all-withheld batches, unjustified inversions)
- Aggregation inspection (HHI, concentration risk, few-producer warnings)
- Trust grade boundary transitions across all three policies
- Trust component weights (sum-to-one, 7 components present)
- Findings generation and severity sorting
- Limitations detection (bias direction present)
- Cross-schema compatibility with all six companion repos
- Malformed and empty input handling
- End-to-end audit with schema validation

## License

MIT
