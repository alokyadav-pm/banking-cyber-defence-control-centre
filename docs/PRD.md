# PRD: Global & Indian Banking Cyber Defence Control Centre (v1.0.0)

## 1. Problem Statement
Modern banks and payment networks operate across **two simultaneous regulatory and threat fronts**:
- **Indian Financial Infrastructure:** UPI instant-payment velocity (NPCI API TPS limits), mule-account layering networks, Authorised Push Payment (APP) social-engineering scams, and the **RBI 2026 Digital Payment Security & Technology Risk Directions**.
- **Global / European Banking Infrastructure:** SEPA Instant & Open Banking APIs governed by **OpenID FAPI 2.0**, **OWASP API Security Top 10**, **EU DORA** (4-hour major ICT incident early-warning SLAs), and **NIST CSF 2.0**.

Siloed tools fail because an attacker chains **Account Takeover -> API Token Abuse -> Instant Mule Payout** in under 90 seconds.

## 2. Core Capabilities (Implemented & CI-Verified)
1. **Defensive Financial-Grade API Posture Gate (`/v1/security/api-posture`)**: Evaluates synthetic banking API configs for FAPI 2.0 sender-constrained tokens (mTLS/DPoP), OAuth PKCE, OWASP API1 BOLA, NPCI TPS rate governors, and PKI certificate expiry—blocking risky deployments automatically.
2. **Mule-Account Graph Analyzer (`/v1/fraud/mule-network`)**: Detects fan-in aggregation hubs, rapid pass-through layering (`outflow/inflow >= 0.85`), and circular shell rings with explainable reasons.
3. **APP Scam Behavioral Risk Engine (`/v1/fraud/app-scam-score`)**: Scores first-time beneficiaries, amount multipliers, active call/screen-share indicators, and 10-minute burst velocity—triggering dynamic scam warnings or cooling-off holds instead of crude static thresholds.
4. **Correlated Bank SOC & Regulatory Governance (`/v1/soc/correlate`)**: Correlates login + API + payment alerts into prioritized P1/P2/P3 incidents with 4-hour DORA/RBI escalation timers and an immutable SHA-256 audit chain.

## 3. Transparency & Clean-Room Disclaimer
- **Control-mapping demonstrator only:** Regulatory mappings (RBI 2026, EU DORA, FAPI 2.0, OWASP, NIST CSF 2.0) illustrate product requirements and do **not** represent formal regulatory certification.
- **100% synthetic & defensive:** Never tests live external bank APIs and contains zero real customer or employer data.
