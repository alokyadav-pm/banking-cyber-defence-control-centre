"""Financial-Grade API Security Posture & FAPI 2.0 / OWASP API Top 10 / NPCI TPS Validator.
Evaluates synthetic banking API specifications and gateway configs defensively (never scans live external systems).
"""
from datetime import datetime, timezone

def evaluate_api_posture(api_cfg: dict) -> dict:
    findings = []
    score = 100

    # FAPI 2.0: Sender-constrained tokens (mTLS or DPoP)
    if not api_cfg.get("mtls_or_dpop_enforced", False):
        score -= 25
        findings.append({
            "control_id": "FAPI2-01",
            "framework": "OpenID FAPI 2.0 / RBI 2026",
            "severity": "CRITICAL",
            "issue": "Bearer tokens are not sender-constrained (mTLS or DPoP missing).",
            "remediation": "Enforce RFC 8705 mTLS or RFC 9449 DPoP certificate-bound access tokens.",
        })

    # OAuth 2.1 + PKCE
    if not api_cfg.get("oauth2_pkce_required", False):
        score -= 15
        findings.append({
            "control_id": "OWASP-API2",
            "framework": "OWASP API2:2023 Broken Authentication",
            "severity": "HIGH",
            "issue": "OAuth 2.0 flow lacks mandatory PKCE (S256) enforcement.",
            "remediation": "Require S256 PKCE and disable implicit/password grant types.",
        })

    # NPCI / Banking API Velocity & TPS Governor
    tps_limit = api_cfg.get("tps_rate_limit", 0)
    if tps_limit <= 0 or tps_limit > 5000:
        score -= 15
        findings.append({
            "control_id": "NPCI-TPS-01",
            "framework": "NPCI UPI API Governance / OWASP API4",
            "severity": "HIGH",
            "issue": f"Unbounded or missing API TPS governor (configured={tps_limit}).",
            "remediation": "Enforce per-PSP/partner TPS quotas with circuit-breaker throttling.",
        })

    # Object-Level Authorization (BOLA)
    if not api_cfg.get("bola_scope_enforced", False):
        score -= 20
        findings.append({
            "control_id": "OWASP-API1",
            "framework": "OWASP API1:2023 Broken Object Level Authorization",
            "severity": "CRITICAL",
            "issue": "Account/consent endpoints lack object-level ownership checks.",
            "remediation": "Bind consent_id and account_id claims to authenticated subject on every call.",
        })

    # Certificate Lifecycle / Expiry Governance
    cert_days = api_cfg.get("tls_cert_days_remaining", 0)
    if cert_days < 15:
        score -= 15
        findings.append({
            "control_id": "PKI-EXP-01",
            "framework": "RBI Cyber Resilience / EU DORA Art. 9",
            "severity": "HIGH" if cert_days > 0 else "CRITICAL",
            "issue": f"TLS/mTLS certificate expires in {cert_days} days.",
            "remediation": "Trigger automated PKI certificate rotation and dual-cert cutover.",
        })

    # Public Swagger / Internal Docs Exposure
    if api_cfg.get("internal_docs_exposed_publicly", False):
        score -= 10
        findings.append({
            "control_id": "OWASP-API9",
            "framework": "OWASP API9:2023 Improper Inventory Management",
            "severity": "MEDIUM",
            "issue": "Internal admin OpenAPI specification exposed on public ingress.",
            "remediation": "Restrict internal OpenAPI specs behind private mTLS gateway.",
        })

    score = max(0, score)
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    gate_decision = "BLOCK_DEPLOYMENT" if critical_count > 0 or score < 70 else "PASS_WITH_WARNINGS" if findings else "PASS"

    return {
        "api_name": api_cfg.get("api_name", "unnamed-banking-api"),
        "posture_score": score,
        "gate_decision": gate_decision,
        "critical_findings": critical_count,
        "findings_count": len(findings),
        "findings": findings,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }
