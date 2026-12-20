"""FastAPI Global & Indian Banking Cyber Defence, FAPI 2.0 & Mule-Fraud Control Centre (OpenAPI 3.1)."""
from typing import Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.fapi_scanner import evaluate_api_posture
from app.mule_graph import analyze_mule_network, evaluate_app_scam_risk
from app.soc_engine import BankSOCStore, REGULATORY_CONTROLS

class APIPostureRequest(BaseModel):
    api_name: str = Field(..., examples=["upi-merchant-payout-v2"])
    mtls_or_dpop_enforced: bool = False
    oauth2_pkce_required: bool = False
    tps_rate_limit: int = 0
    bola_scope_enforced: bool = False
    tls_cert_days_remaining: int = 90
    internal_docs_exposed_publicly: bool = False

class TransferEdge(BaseModel):
    source_account: str
    target_account: str
    amount_minor: int = Field(..., gt=0)

class MuleGraphRequest(BaseModel):
    transfers: list[TransferEdge]

class APPScamRequest(BaseModel):
    tx_id: str = Field(..., examples=["UPI-TX-88912"])
    rail: str = Field(default="UPI", pattern="^(UPI|IMPS|SEPA_INSTANT|FEDNOW)$")
    amount_minor: int = Field(..., gt=0)
    customer_avg_amount_minor: int = Field(..., gt=0)
    is_first_time_beneficiary: bool = False
    active_phone_call_or_screen_share: bool = False
    velocity_tx_last_10m: int = 0
    new_device_or_sim_swap: bool = False

class SOCCorrelationRequest(BaseModel):
    account_id: str = Field(..., examples=["ACCT-IN-90421"])
    suspicious_login: bool = False
    api_token_anomaly: bool = False
    high_risk_payment: bool = False

class SOCResolutionRequest(BaseModel):
    analyst_id: str = Field(..., examples=["SOC-LEAD-04"])
    decision: str = Field(..., examples=["CONFIRMED_ATO_ACCOUNT_LOCKED"])

def create_app() -> FastAPI:
    app = FastAPI(
        title="Global & Indian Banking Cyber Defence Control Centre",
        version="1.0.0",
        description="Defensive Banking Cybersecurity, FAPI 2.0 / OWASP API Posture, UPI/SEPA Mule-Graph & APP Scam Prevention, and RBI 2026 / EU DORA SOC Correlation Engine (100% synthetic demonstrator).",
    )
    soc = BankSOCStore()

    @app.get("/health")
    def health():
        return {"status": "ok", "version": "1.0.0", "soc_audit_chain_intact": soc.verify_audit_chain()}

    @app.get("/v1/governance/controls")
    def list_controls():
        return {
            "disclaimer": "Control-mapping demonstrator only; does not constitute formal regulatory certification.",
            "total_controls": len(REGULATORY_CONTROLS),
            "controls": REGULATORY_CONTROLS,
        }

    @app.post("/v1/security/api-posture")
    def check_api_posture(req: APIPostureRequest):
        return evaluate_api_posture(req.model_dump())

    @app.post("/v1/fraud/mule-network")
    def detect_mule_network(req: MuleGraphRequest):
        return analyze_mule_network([e.model_dump() for e in req.transfers])

    @app.post("/v1/fraud/app-scam-score")
    def score_app_scam(req: APPScamRequest):
        return evaluate_app_scam_risk(req.model_dump())

    @app.post("/v1/soc/correlate")
    def correlate_soc_incident(req: SOCCorrelationRequest):
        return soc.correlate_event(req.model_dump())

    @app.post("/v1/soc/incidents/{incident_id}/resolve")
    def resolve_soc_incident(incident_id: str, req: SOCResolutionRequest):
        updated = soc.resolve_incident(incident_id, req.analyst_id, req.decision)
        if not updated:
            raise HTTPException(status_code=404, detail="SOC incident not found")
        return updated

    @app.get("/v1/soc/audit-verify")
    def verify_soc_audit():
        return {"incident_count": len(soc.incidents), "audit_chain_intact": soc.verify_audit_chain()}

    return app

app = create_app()
