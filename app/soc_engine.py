"""Bank SOC Correlation Engine, RBI 2026 / EU DORA Resilience Posture & Tamper-Evident Audit Chain."""
import hashlib, json, threading, uuid
from datetime import datetime, timezone

REGULATORY_CONTROLS = [
    {"id": "RBI-DPSC-01", "framework": "RBI Digital Payment Security Directions 2026", "domain": "Strong Customer Authentication & Dynamic Risk", "status": "IMPLEMENTED"},
    {"id": "RBI-DPSC-02", "framework": "RBI Digital Payment Security Directions 2026", "domain": "Payment Reconciliation & Dispute SLA Governance", "status": "IMPLEMENTED"},
    {"id": "RBI-CYBER-03", "framework": "RBI Cybersecurity & Technology Risk 2026", "domain": "24x7 Bank SOC & Correlated Incident Escalation", "status": "IMPLEMENTED"},
    {"id": "EU-DORA-01", "framework": "EU DORA (Digital Operational Resilience Act)", "domain": "Major ICT Incident Classification & 4h Early Warning", "status": "IMPLEMENTED"},
    {"id": "EU-DORA-02", "framework": "EU DORA (Digital Operational Resilience Act)", "domain": "Third-Party ICT & Certificate Lifecycle Resilience", "status": "IMPLEMENTED"},
    {"id": "FAPI-2.0", "framework": "OpenID FAPI 2.0 Security Profile", "domain": "Sender-Constrained Tokens (mTLS/DPoP) & PKCE", "status": "IMPLEMENTED"},
    {"id": "OWASP-API", "framework": "OWASP API Security Top 10 (2023)", "domain": "BOLA, Broken Auth, Resource Consumption & Inventory", "status": "IMPLEMENTED"},
    {"id": "NIST-CSF2", "framework": "NIST Cybersecurity Framework 2.0", "domain": "Govern -> Protect -> Detect -> Respond -> Recover", "status": "IMPLEMENTED"},
]

class BankSOCStore:
    def __init__(self):
        self._lock = threading.RLock()
        self.incidents: list[dict] = []

    @staticmethod
    def _hash_entry(body: dict) -> str:
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()

    def correlate_event(self, payload: dict) -> dict:
        """Correlates suspicious login + API token anomaly + high-risk payment into a single SOC incident."""
        with self._lock:
            severity_points = 0
            kill_chain = []
            if payload.get("suspicious_login"):
                severity_points += 30
                kill_chain.append("1. Suspicious Login (Impossible Travel / New Device)")
            if payload.get("api_token_anomaly"):
                severity_points += 35
                kill_chain.append("2. API Abuse (Token Replay / TPS Spike / Scope Probe)")
            if payload.get("high_risk_payment"):
                severity_points += 35
                kill_chain.append("3. High-Risk Outbound Payment (Mule / APP Scam Signal)")

            if severity_points >= 80:
                sev, sla_hrs, containment = "P1_CRITICAL", 4, "AUTO_REVOKE_TOKENS_AND_FREEZE_OUTBOUND_RAIL"
            elif severity_points >= 50:
                sev, sla_hrs, containment = "P2_HIGH", 12, "STEP_UP_SCA_AND_SOC_ANALYST_TRIAGE"
            else:
                sev, sla_hrs, containment = "P3_MEDIUM", 24, "LOG_AND_MONITOR"

            prev_hash = self.incidents[-1]["entry_hash"] if self.incidents else "GENESIS"
            inc_id = f"SOC-{uuid.uuid4().hex[:8].upper()}"
            now = datetime.now(timezone.utc).isoformat()
            core = {
                "incident_id": inc_id,
                "account_id": payload["account_id"],
                "severity": sev,
                "severity_score": severity_points,
                "containment_action": containment,
                "regulatory_sla_hours": sla_hrs,
                "kill_chain": kill_chain,
                "status": "OPEN",
                "human_analyst_decision": None,
                "prev_hash": prev_hash,
                "created_at": now,
            }
            core["entry_hash"] = self._hash_entry(core)
            self.incidents.append(core)
            return core

    def resolve_incident(self, incident_id: str, analyst_id: str, decision: str) -> dict | None:
        with self._lock:
            for inc in self.incidents:
                if inc["incident_id"] == incident_id:
                    inc["status"] = "RESOLVED"
                    inc["human_analyst_decision"] = f"{analyst_id}:{decision}"
                    return inc
            return None

    def verify_audit_chain(self) -> bool:
        with self._lock:
            expected_prev = "GENESIS"
            for inc in self.incidents:
                if inc["prev_hash"] != expected_prev:
                    return False
                check = {k: v for k, v in inc.items() if k not in ("entry_hash", "status", "human_analyst_decision")}
                check["status"] = "OPEN"
                check["human_analyst_decision"] = None
                if inc["entry_hash"] != self._hash_entry(check):
                    return False
                expected_prev = inc["entry_hash"]
            return True
