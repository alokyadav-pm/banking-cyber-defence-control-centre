"""UPI / Instant-Payment Mule Account Graph Analyzer & Authorised Push Payment (APP) Scam Engine.
100% deterministic, explainable pure-Python graph & behavioral risk scoring (synthetic data only).
"""
from collections import defaultdict

def analyze_mule_network(edges: list[dict]) -> dict:
    """Detects classic mule-account topologies:
    1. Fan-in aggregation hubs (>= 3 distinct senders feeding one mule account)
    2. Rapid pass-through / layering (inflow almost immediately forwarded out: out/in ratio >= 0.85)
    3. Circular layering rings (A -> B -> C -> A)
    """
    in_senders = defaultdict(set)
    out_receivers = defaultdict(set)
    in_vol = defaultdict(int)
    out_vol = defaultdict(int)
    adj = defaultdict(set)

    for e in edges:
        src, dst, amt = e["source_account"], e["target_account"], e["amount_minor"]
        in_senders[dst].add(src)
        out_receivers[src].add(dst)
        in_vol[dst] += amt
        out_vol[src] += amt
        adj[src].add(dst)

    suspect_mules = []
    all_nodes = set(in_senders.keys()) | set(out_receivers.keys())
    for node in sorted(all_nodes):
        reasons = []
        risk = 0
        fan_in = len(in_senders[node])
        fan_out = len(out_receivers[node])
        iv, ov = in_vol[node], out_vol[node]
        passthrough_ratio = round(ov / iv, 2) if iv > 0 else 0.0

        if fan_in >= 3:
            risk += 45
            reasons.append(f"High fan-in aggregation ({fan_in} distinct senders)")
        if iv > 0 and ov > 0 and passthrough_ratio >= 0.85:
            risk += 35
            reasons.append(f"Rapid pass-through layering (out/in ratio={passthrough_ratio})")
        if fan_in >= 2 and fan_out >= 2:
            risk += 15
            reasons.append(f"Transit hub pattern (fan_in={fan_in}, fan_out={fan_out})")

        if risk >= 50:
            suspect_mules.append({
                "account_id": node,
                "mule_risk_score": min(100, risk),
                "fan_in_count": fan_in,
                "fan_out_count": fan_out,
                "inflow_minor": iv,
                "outflow_minor": ov,
                "passthrough_ratio": passthrough_ratio,
                "explainable_reasons": reasons,
            })

    # Detect 3-node or longer directed cycles (layering rings)
    rings = []
    visited_cycles = set()
    for start in sorted(adj.keys()):
        stack = [(start, [start])]
        while stack:
            curr, path = stack.pop()
            for nxt in sorted(adj.get(curr, [])):
                if nxt == start and len(path) >= 3:
                    canon = tuple(sorted(path))
                    if canon not in visited_cycles:
                        visited_cycles.add(canon)
                        rings.append(path + [start])
                elif nxt not in path and len(path) < 5:
                    stack.append((nxt, path + [nxt]))

    return {
        "nodes_analyzed": len(all_nodes),
        "edges_analyzed": len(edges),
        "suspect_mule_accounts": suspect_mules,
        "circular_layering_rings": rings,
        "network_alert_level": "CRITICAL" if (suspect_mules or rings) else "LOW",
    }

def evaluate_app_scam_risk(tx: dict) -> dict:
    """Scores Authorised Push Payment (APP) social-engineering scam risk on UPI / SEPA Instant."""
    score = 0
    signals = []

    if tx.get("is_first_time_beneficiary", False):
        score += 30
        signals.append("First-time payee/beneficiary with no prior transfer history")

    avg_amt = max(1, tx.get("customer_avg_amount_minor", 10000))
    ratio = tx["amount_minor"] / avg_amt
    if ratio >= 5.0:
        score += 30
        signals.append(f"Transfer amount is {ratio:.1f}x customer baseline average")

    if tx.get("active_phone_call_or_screen_share", False):
        score += 30
        signals.append("Active call/screen-share social-engineering telemetry detected")

    if tx.get("velocity_tx_last_10m", 0) >= 3:
        score += 20
        signals.append(f"High burst velocity ({tx['velocity_tx_last_10m']} transfers in 10 minutes)")

    if tx.get("new_device_or_sim_swap", False):
        score += 25
        signals.append("Recent device change or SIM-swap indicator")

    score = min(100, score)
    if score >= 75:
        action = "HOLD_FOR_COOLING_OFF_AND_CALLBACK"
    elif score >= 45:
        action = "DYNAMIC_SCAM_WARNING_AND_STEP_UP_SCA"
    else:
        action = "ALLOW_STANDARD_RAIL"

    return {
        "tx_id": tx["tx_id"],
        "rail": tx.get("rail", "UPI"),
        "app_scam_score": score,
        "recommended_action": action,
        "explainable_signals": signals,
    }
