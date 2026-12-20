# ADR-001: Deterministic Graph Heuristics & FAPI 2.0 Policy Gates Before ML/LLM Escalation

## Status
Accepted (v1.0.0)

## Context
Banking cybersecurity teams face two opposite failure modes: black-box ML models that investigators cannot explain to regulators (RBI/DORA), and slow post-hoc SIEM batch jobs that alert hours after instant UPI/SEPA funds have already left via mule accounts.

## Decision
1. **Deterministic Real-Time Guardrails First:** Execute sub-millisecond FAPI 2.0 posture checks, APP scam behavioral scoring, and directed-graph mule topology detection synchronously in the control plane.
2. **Explainable Reason Codes by Construction:** Every risk score and deployment block emits explicit, regulator-readable `control_id` and `explainable_reasons` arrays.
3. **Human-in-the-Loop SOC Resolution:** Automated containment revokes tokens and pauses high-risk rails, while final case disposition is recorded by a named SOC analyst against a SHA-256 hash-chained audit trail.
