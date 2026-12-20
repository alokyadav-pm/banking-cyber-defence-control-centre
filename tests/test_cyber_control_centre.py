"""12 End-to-End Integration Tests for the Banking Cyber Defence, FAPI 2.0 & Mule-Fraud Control Centre."""
import unittest
from fastapi.testclient import TestClient
from app.main import create_app

class TestBankingCyberDefenceControlCentre(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app())

    def test_01_health_and_governance_controls(self):
        h = self.client.get("/health").json()
        self.assertEqual(h["status"], "ok")
        self.assertTrue(h["soc_audit_chain_intact"])
        c = self.client.get("/v1/governance/controls").json()
        self.assertGreaterEqual(c["total_controls"], 8)

    def test_02_fapi2_compliant_api_passes_release_gate(self):
        cfg = {
            "api_name": "sepa-instant-fapi2-v2",
            "mtls_or_dpop_enforced": True,
            "oauth2_pkce_required": True,
            "tps_rate_limit": 1200,
            "bola_scope_enforced": True,
            "tls_cert_days_remaining": 120,
            "internal_docs_exposed_publicly": False,
        }
        r = self.client.post("/v1/security/api-posture", json=cfg).json()
        self.assertEqual(r["posture_score"], 100)
        self.assertEqual(r["gate_decision"], "PASS")

    def test_03_missing_mtls_and_bola_blocks_deployment(self):
        cfg = {
            "api_name": "legacy-upi-partner-api",
            "mtls_or_dpop_enforced": False,
            "oauth2_pkce_required": True,
            "tps_rate_limit": 0,
            "bola_scope_enforced": False,
            "tls_cert_days_remaining": 5,
            "internal_docs_exposed_publicly": True,
        }
        r = self.client.post("/v1/security/api-posture", json=cfg).json()
        self.assertEqual(r["gate_decision"], "BLOCK_DEPLOYMENT")
        self.assertGreaterEqual(r["critical_findings"], 2)
        ids = {f["control_id"] for f in r["findings"]}
        self.assertIn("FAPI2-01", ids)
        self.assertIn("OWASP-API1", ids)
        self.assertIn("NPCI-TPS-01", ids)
        self.assertIn("PKI-EXP-01", ids)

    def test_04_expiring_tls_certificate_triggers_pki_finding(self):
        cfg = {
            "api_name": "aa-fiu-consent-gateway",
            "mtls_or_dpop_enforced": True,
            "oauth2_pkce_required": True,
            "tps_rate_limit": 500,
            "bola_scope_enforced": True,
            "tls_cert_days_remaining": 7,
            "internal_docs_exposed_publicly": False,
        }
        r = self.client.post("/v1/security/api-posture", json=cfg).json()
        self.assertEqual(r["gate_decision"], "PASS_WITH_WARNINGS")
        self.assertEqual(r["findings"][0]["control_id"], "PKI-EXP-01")

    def test_05_mule_graph_detects_fan_in_and_rapid_passthrough(self):
        transfers = [
            {"source_account": "VICTIM-01", "target_account": "MULE-HUB-9", "amount_minor": 400000},
            {"source_account": "VICTIM-02", "target_account": "MULE-HUB-9", "amount_minor": 350000},
            {"source_account": "VICTIM-03", "target_account": "MULE-HUB-9", "amount_minor": 250000},
            {"source_account": "MULE-HUB-9", "target_account": "EXIT-CRYPTO-1", "amount_minor": 960000},
        ]
        r = self.client.post("/v1/fraud/mule-network", json={"transfers": transfers}).json()
        self.assertEqual(r["network_alert_level"], "CRITICAL")
        self.assertEqual(len(r["suspect_mule_accounts"]), 1)
        mule = r["suspect_mule_accounts"][0]
        self.assertEqual(mule["account_id"], "MULE-HUB-9")
        self.assertGreaterEqual(mule["mule_risk_score"], 80)

    def test_06_mule_graph_detects_circular_layering_ring(self):
        transfers = [
            {"source_account": "SHELL-A", "target_account": "SHELL-B", "amount_minor": 500000},
            {"source_account": "SHELL-B", "target_account": "SHELL-C", "amount_minor": 495000},
            {"source_account": "SHELL-C", "target_account": "SHELL-A", "amount_minor": 490000},
        ]
        r = self.client.post("/v1/fraud/mule-network", json={"transfers": transfers}).json()
        self.assertEqual(r["network_alert_level"], "CRITICAL")
        self.assertEqual(len(r["circular_layering_rings"]), 1)

    def test_07_benign_p2p_graph_stays_low_risk(self):
        transfers = [
            {"source_account": "USER-1", "target_account": "MERCHANT-CAFE", "amount_minor": 4500},
            {"source_account": "USER-2", "target_account": "MERCHANT-BOOK", "amount_minor": 12000},
        ]
        r = self.client.post("/v1/fraud/mule-network", json={"transfers": transfers}).json()
        self.assertEqual(r["network_alert_level"], "LOW")
        self.assertEqual(len(r["suspect_mule_accounts"]), 0)

    def test_08_app_scam_high_risk_triggers_cooling_off_hold(self):
        tx = {
            "tx_id": "UPI-9901",
            "rail": "UPI",
            "amount_minor": 9500000,
            "customer_avg_amount_minor": 300000,
            "is_first_time_beneficiary": True,
            "active_phone_call_or_screen_share": True,
            "velocity_tx_last_10m": 4,
            "new_device_or_sim_swap": False,
        }
        r = self.client.post("/v1/fraud/app-scam-score", json=tx).json()
        self.assertGreaterEqual(r["app_scam_score"], 75)
        self.assertEqual(r["recommended_action"], "HOLD_FOR_COOLING_OFF_AND_CALLBACK")

    def test_09_app_scam_medium_risk_triggers_step_up_sca(self):
        tx = {
            "tx_id": "SEPA-4410",
            "rail": "SEPA_INSTANT",
            "amount_minor": 150000,
            "customer_avg_amount_minor": 20000,
            "is_first_time_beneficiary": True,
            "active_phone_call_or_screen_share": False,
            "velocity_tx_last_10m": 1,
            "new_device_or_sim_swap": False,
        }
        r = self.client.post("/v1/fraud/app-scam-score", json=tx).json()
        self.assertEqual(r["recommended_action"], "DYNAMIC_SCAM_WARNING_AND_STEP_UP_SCA")

    def test_10_soc_correlates_login_api_and_payment_into_p1_critical(self):
        ev = {
            "account_id": "ACCT-IN-90421",
            "suspicious_login": True,
            "api_token_anomaly": True,
            "high_risk_payment": True,
        }
        r = self.client.post("/v1/soc/correlate", json=ev).json()
        self.assertEqual(r["severity"], "P1_CRITICAL")
        self.assertEqual(r["regulatory_sla_hours"], 4)
        self.assertEqual(r["containment_action"], "AUTO_REVOKE_TOKENS_AND_FREEZE_OUTBOUND_RAIL")
        self.assertEqual(len(r["kill_chain"]), 3)

    def test_11_soc_human_analyst_resolution_and_hash_chain_integrity(self):
        inc = self.client.post("/v1/soc/correlate", json={
            "account_id": "ACCT-DE-3001", "suspicious_login": True, "api_token_anomaly": True, "high_risk_payment": False
        }).json()
        res = self.client.post(
            f"/v1/soc/incidents/{inc['incident_id']}/resolve",
            json={"analyst_id": "SOC-ANALYST-07", "decision": "REVOKED_OAUTH_SESSION"},
        ).json()
        self.assertEqual(res["status"], "RESOLVED")
        self.assertEqual(res["human_analyst_decision"], "SOC-ANALYST-07:REVOKED_OAUTH_SESSION")
        audit = self.client.get("/v1/soc/audit-verify").json()
        self.assertTrue(audit["audit_chain_intact"])

    def test_12_unknown_soc_incident_returns_404(self):
        r = self.client.post("/v1/soc/incidents/SOC-DOESNOTEXIST/resolve", json={"analyst_id": "A1", "decision": "CLOSE"})
        self.assertEqual(r.status_code, 404)

if __name__ == "__main__":
    unittest.main()
