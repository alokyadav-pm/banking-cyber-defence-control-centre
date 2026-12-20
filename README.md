# Global & Indian Banking Cyber Defence Control Centre

[![Banking Cyber Defence CI](https://github.com/alokyadav-pm/banking-cyber-defence-control-centre/actions/workflows/cyber-ci.yml/badge.svg)](https://github.com/alokyadav-pm/banking-cyber-defence-control-centre/actions/workflows/cyber-ci.yml)

**Live Interactive Control Centre (GitHub Pages):** [Launch Cyber Defence Simulator ↗](https://alokyadav-pm.github.io/banking-cyber-defence-control-centre/)

A defensive, CI-verified FastAPI banking cybersecurity & financial-crime control centre connecting **Indian financial infrastructure** (UPI/NPCI API TPS governance, mule-account networks, APP scam prevention, RBI 2026 Digital Payment Security & Tech Risk Directions) with **Global/EU banking standards** (OpenID FAPI 2.0, OWASP API Top 10, EU DORA 4-hour incident SLAs, and NIST CSF 2.0).

## Architecture
```mermaid
flowchart LR
    A["Banking APIs (UPI / AA / SEPA / Open Banking)"] --> B["FAPI 2.0 & OWASP API Posture Gate"]
    A --> C["Mule-Account Graph & APP Scam Engine"]
    B --> D["Bank SOC Kill-Chain Correlator (RBI 2026 / EU DORA)"]
    C --> D
    D --> E["Automated Containment + Human SOC Analyst + SHA-256 Audit Chain"]
```

## What This Working FastAPI Application Proves (12/12 CI-Verified Tests)
- **Financial-Grade API Security Gate (`POST /v1/security/api-posture`):** Blocks API deployments missing FAPI 2.0 mTLS/DPoP, OAuth PKCE, OWASP API1 BOLA checks, NPCI TPS governors, or approaching PKI certificate expiry.
- **Directed-Graph Mule Network Detection (`POST /v1/fraud/mule-network`):** Flags fan-in aggregation hubs, rapid pass-through layering (`>= 85%` outflow ratio), and circular shell-account rings with explainable metrics.
- **APP Scam Behavioral Prevention (`POST /v1/fraud/app-scam-score`):** Detects social-engineering indicators (first-time payee + amount spike + active call/screen-share + burst velocity) and triggers dynamic cooling-off holds rather than static thresholds.
- **Correlated Bank SOC & Regulatory Audit Chain (`POST /v1/soc/correlate`):** Links suspicious login + API token abuse + high-risk payment into P1 Critical incidents with 4-hour EU DORA / RBI SLAs and SHA-256 tamper-evident logging.

## Documentation
- [`docs/PRD.md`](docs/PRD.md) — Executive PRD, Indian + Global regulatory scope, and clean-room boundaries.
- [`docs/ADR-001-graph-mule-and-fapi-guardrails.md`](docs/ADR-001-graph-mule-and-fapi-guardrails.md) — Architectural rationale for deterministic explainable guardrails + human SOC sign-off.

## Run Locally or via Docker
```bash
pip install -r requirements.txt
python -m pytest -v tests/test_cyber_control_centre.py
uvicorn app.main:app --reload
# Interactive OpenAPI 3.1 Swagger UI -> http://127.0.0.1:8000/docs
```

*Disclaimer: 100% synthetic, defensive personal reference demonstrator built on personal hardware outside working hours. Control mappings to RBI 2026, EU DORA, FAPI 2.0, and OWASP illustrate product architecture only and do not represent formal regulatory certification or any employer's systems.*
