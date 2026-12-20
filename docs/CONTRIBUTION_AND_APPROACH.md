# My Contribution & Development Approach (Banking Cyber Defence Control Centre)

- **Problem Identified:** Siloed bank security controls fail when attackers chain Account Takeover -> API Token Abuse -> Instant UPI/SEPA Mule Payout in under 90 seconds.
- **Architectural Decisions & Rejected Alternatives:** Chose deterministic, explainable directed-graph heuristics (fan-in, pass-through ratio, circular rings) and dynamic APP scam cooling-off over opaque black-box ML or rigid monetary thresholds so fraud ops can balance customer friction vs. loss prevention.
- **AI-Assisted Development & Personal Verification:** Used AI tools for scaffolding while personally designing the RBI 2026 / EU DORA / FAPI 2.0 / OWASP control-mapping demonstrator, verifying all 12/12 FastAPI integration tests in CI, and publishing `v1.0.0`.
- **Known Limitations Before Production:** Defensive synthetic control-mapping demonstrator only—not formal RBI, PCI DSS, or EU DORA certification, and never scans live external banking APIs.
