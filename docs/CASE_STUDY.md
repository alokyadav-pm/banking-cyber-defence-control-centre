# Product Case Study: Global & Indian Banking Cyber Defence Control Centre (v1.0.0)

## 1. Business Problem & Market Context
Instant payment rails (**UPI / IMPS** in India, **SEPA Instant** in Europe) settle funds irrevocably in seconds. Modern attackers exploit the gap between siloed security teams by executing a **3-stage kill-chain in under 90 seconds**:
1. Account Takeover (SIM swap / credential phishing),
2. Misconfigured partner API abuse (missing mTLS/DPoP, broken BOLA, or missing NPCI TPS rate limits), and
3. Rapid fund layering through fan-in mule accounts and circular shell rings.

Simultaneously, banks must operationalize **RBI 2026 Digital Payment Security & Technology Risk Directions**, **OpenID FAPI 2.0**, **OWASP API Security Top 10**, and **EU DORA** (4-hour major ICT incident early-warning SLAs).

## 2. Target Users & Jobs-to-be-Done
- **Bank API Platform PM / AppSec Lead:** Block non-compliant partner APIs in CI/CD before production exposure (FAPI 2.0, PKCE, BOLA, TPS limits, expiring TLS certs).
- **Financial Crime & Fraud Ops Manager:** Detect mule hubs, circular rings, and Authorised Push Payment (APP) social-engineering scams with regulator-readable explanations.
- **Bank SOC Lead:** Correlate login, API, and payment anomalies into prioritized P1/P2/P3 incidents with automated containment and human sign-off.

## 3. Prioritization & Architectural Trade-Offs
- **Deterministic Explainable Graph Heuristics First:** Chosen over opaque black-box ML so every mule alert (`fan_in >= 3`, `passthrough_ratio >= 0.85`, circular cycles) and APP scam hold emits plain-English reason codes suitable for RBI/DORA regulatory review.
- **Dynamic Cooling-Off vs. Static Thresholds:** APP scam scoring combines first-time payee, amount multiplier, active phone-call/screen-share telemetry, and 10-minute burst velocity—reducing false friction on legitimate high-value transfers.
- **Automated Containment + Human Disposition:** P1 incidents trigger immediate token revocation and rail freeze while preserving human analyst resolution on an immutable SHA-256 hash chain.

## 4. Verified Outcomes (`12/12` CI-Passing Tests)
- **FAPI 2.0 / OWASP Gate (`test_02`–`test_04`):** Clean APIs score `100/100 (PASS)`; missing mTLS/BOLA/TPS or expiring certificates return `BLOCK_DEPLOYMENT` with mapped `control_id` remediations.
- **Mule Graph & Ring Detection (`test_05`–`test_07`):** Flags 3-sender fan-in hubs (`96%` pass-through) and 3-node circular rings while keeping benign P2P traffic at `LOW`.
- **APP Scam & SOC Kill-Chain Correlation (`test_08`–`test_12`):** Correlates Login + API + Payment into `P1_CRITICAL` with a 4-hour DORA/RBI SLA and verified SHA-256 audit chain.

## 5. Known Limitations & Roadmap (`v1.1.0`)
- Control-mapping demonstrator only (not formal RBI, PCI DSS, or EU DORA certification; defensive synthetic lab only—never scans external bank APIs).
- **Next (`v1.1.0`):** Neo4j/graph persistence option, SAR/STR regulatory report export, and automated dependency/SAST scanning workflow.
