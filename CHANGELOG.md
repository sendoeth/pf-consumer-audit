# Changelog

## 1.0.0 (2026-03-29)

### Added
- `audit_protocol.json` — JSON Schema (draft 2020-12) defining consumer audit report format with 12 definitions
- `audit_producer.py` — standalone CLI and library for auditing signal producers
  - Schema compliance validation against all six companion repo schemas
  - Proof surface freshness verification with configurable staleness threshold
  - Independent reputation score recomputation (proof-protocol and resolution-protocol v2 formulas)
  - CUSUM drift status verification
  - Routing gate audit with weak symbol inversion justification checking
  - Multi-producer aggregation inspection with HHI concentration risk
  - 7-dimension weighted trust model with three configurable policies
  - Hard gates: schema failure and DEGRADED drift force DO_NOT_TRUST
  - Cold start detection (< 100 resolved signals)
  - Severity-sorted actionable findings
  - Honest limitations with bias direction and magnitude
- `example_audit/clean_producer.json` — Trust A (0.9305), TRUST verdict
- `example_audit/degraded_producer.json` — Trust B (0.7518), DO_NOT_TRUST verdict (DEGRADED drift hard gate)
- 105 tests across 26 test classes
