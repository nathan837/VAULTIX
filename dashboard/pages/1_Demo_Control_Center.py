"""Vaultix Demo Control Center — Streamlit multipage UI.

Lets you run the entire 3-node hackathon demo ("Option A") from the GUI
without typing terminal commands. Leaves the existing tabs in `app.py` intact.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import requests
import streamlit as st

# Ensure `dashboard/` is on sys.path so `demo_control` imports cleanly when
# Streamlit runs `dashboard/app.py` or `dashboard/pages/1_Demo_Control_Center.py`.
DASHBOARD_DIR = Path(__file__).resolve().parents[1]
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

from demo_control import (  # noqa: E402
    REPO_ROOT,
    all_nodes_health,
    binary_path,
    build_binary,
    get_node_url,
    read_node_env,
    read_node_log,
    reset_demo,
    restart_node,
    setup_nodes,
    start_all,
    stop_all,
    update_nodes_rpc_url,
)
from demo_control.devnet_stager import DEMO_DATA_PATH, DEVNET_RPC_URL, stage_devnet_demo  # noqa: E402
from demo_control.mock_rpc import (  # noqa: E402
    DEFAULT_MOCK_PORT,
    FIXTURES_DIR,
    is_mock_rpc_running,
    load_demo_data,
    record_fixtures,
    start_mock_rpc,
    stop_mock_rpc,
)

MOCK_RPC_URL = f"http://127.0.0.1:{DEFAULT_MOCK_PORT}"


def _api_headers(node_num: int) -> Dict[str, str]:
    """Builds JSON headers, automatically attaching VAULTIX_API_KEY if configured."""
    headers = {"Content-Type": "application/json"}
    env = read_node_env(node_num)
    api_key = env.get("VAULTIX_API_KEY", "").strip()
    if api_key:
        headers["x-api-key"] = api_key
    return headers


def _call_api(
    method: str,
    node_num: int,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[bool, int, Any, str]:
    """Calls a Vaultix node HTTP endpoint and formats 4xx/5xx/network errors in plain English.

    Returns `(ok, status_code, json_or_text_body, plain_english_error)`.
    """
    url = f"{get_node_url(node_num)}{path}"
    try:
        resp = requests.request(
            method=method,
            url=url,
            headers=_api_headers(node_num),
            json=payload,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return (
            False,
            0,
            None,
            f"Could not reach Node {node_num} at {url}. Is it started? Underlying error: {exc}",
        )

    try:
        body: Any = resp.json()
    except ValueError:
        body = resp.text

    if 200 <= resp.status_code < 300:
        return True, resp.status_code, body, ""

    detail = body.get("message", body) if isinstance(body, dict) else body
    if 400 <= resp.status_code < 500:
        msg = (
            f"HTTP {resp.status_code} (Client/Request Rejected): Your request was rejected by "
            f"Node {node_num}. Detail: {detail}"
        )
    else:
        msg = (
            f"HTTP {resp.status_code} (Server/RPC Error): Node {node_num} or Solana RPC failed. "
            f"Detail: {detail}"
        )
    return False, resp.status_code, body, msg


def _active_demo_data(mode: str) -> Dict[str, Any]:
    """Returns active signatures/addresses for the selected mode (Replay vs Live Devnet)."""
    if mode == "Live devnet" and DEMO_DATA_PATH.exists():
        return json.loads(DEMO_DATA_PATH.read_text(encoding="utf-8"))
    return load_demo_data(FIXTURES_DIR)


# ---------------------------------------------------------------------------
# Guided Demo Step Helpers (used by both individual buttons and Auto-Run)
# ---------------------------------------------------------------------------


def _run_step_1(clean_sig: str) -> Tuple[bool, str]:
    """Step 1: Assess clean transaction on Node 1."""
    ok, code, body, err = _call_api(
        "POST", 1, "/api/v1/assess/transaction", {"signature": clean_sig}, timeout=20.0
    )
    if not ok:
        return False, err
    st.session_state["step1_result"] = body
    ra = body.get("risk_assessment", {})
    return True, f"Clean tx assessed: score={ra.get('risk_score')}, level={ra.get('risk_level')}"


def _run_step_2(scam_sig: str) -> Tuple[bool, str]:
    """Step 2: Assess scam delegation transaction on Node 1."""
    ok, code, body, err = _call_api(
        "POST", 1, "/api/v1/assess/transaction", {"signature": scam_sig}, timeout=20.0
    )
    if not ok:
        return False, err
    st.session_state["step2_result"] = body
    report = body.get("threat_report") or {}
    report_id = report.get("id")
    if not report_id:
        return False, (
            "Node 1 assessed the transaction, but no ThreatReport was generated "
            "(severity must be >= 50)."
        )
    st.session_state["demo_report_id"] = report_id
    st.session_state["demo_reporter_id"] = report.get("reporter_id")
    # Capture baseline reputation before confirmations.
    rep_id = report.get("reporter_id")
    if rep_id:
        ok_rep, _, rep_body, _ = _call_api("GET", 1, f"/api/v1/reputation/{rep_id}")
        if ok_rep:
            st.session_state["step2_rep_before"] = rep_body
    return True, f"Scam tx assessed! Report {report_id} broadcast to {body.get('peers_notified')} peers."


def _run_step_3(report_id: str) -> Tuple[bool, str]:
    """Step 3: Check Node 2 and Node 3 received the report."""
    ok2, _, body2, err2 = _call_api("GET", 2, f"/api/v1/reports/{report_id}")
    if not ok2:
        return False, f"Node 2 check failed: {err2}"
    ok3, _, body3, err3 = _call_api("GET", 3, f"/api/v1/reports/{report_id}")
    if not ok3:
        return False, f"Node 3 check failed: {err3}"
    st.session_state["step3_result"] = {"node2": body2, "node3": body3}
    return True, f"Node 2 status={body2.get('status')}, Node 3 status={body3.get('status')}."


def _run_step_4(report_id: str) -> Tuple[bool, str]:
    """Step 4: Confirm the report from Node 2, then from Node 3."""
    payload = {"evidence": ["Independent Solana RPC verification confirmed unlimited approve"]}
    ok2, _, body2, err2 = _call_api("POST", 2, f"/api/v1/reports/{report_id}/confirm", payload)
    if not ok2:
        return False, f"Node 2 confirm failed: {err2}"
    ok3, _, body3, err3 = _call_api("POST", 3, f"/api/v1/reports/{report_id}/confirm", payload)
    if not ok3:
        return False, f"Node 3 confirm failed: {err3}"
    st.session_state["step4_result"] = {"node2": body2, "node3": body3}
    return True, f"Confirmed by Node 2 & Node 3! Resulting status: {body3.get('status')}."


def _run_step_5(report_id: str, reporter_id: str) -> Tuple[bool, str]:
    """Step 5: Show updated report status and reporter reputation on Node 1."""
    ok_r, _, body_r, err_r = _call_api("GET", 1, f"/api/v1/reports/{report_id}")
    if not ok_r:
        return False, err_r
    ok_rep, _, body_rep, err_rep = _call_api("GET", 1, f"/api/v1/reputation/{reporter_id}")
    if not ok_rep:
        return False, err_rep
    st.session_state["step5_result"] = {"report": body_r, "reputation": body_rep}
    return (
        True,
        f"Node 1 report status={body_r.get('status')}, "
        f"reputation score={body_rep.get('score'):.2f} (corroborated={body_rep.get('corroborated')}).",
    )


def _run_step_6(scam_sig: str) -> Tuple[bool, str]:
    """Step 6: Re-assess the scam transaction on Node 1 for Before vs After comparison."""
    ok, _, body, err = _call_api(
        "POST", 1, "/api/v1/assess/transaction", {"signature": scam_sig}, timeout=20.0
    )
    if not ok:
        return False, err
    st.session_state["step6_result"] = body
    return True, "Re-assessed scam transaction on Node 1."


def _run_step_7(reporter_id: str) -> Tuple[bool, str]:
    """Step 7 (Bonus): Send a forged report (invalid Ed25519 signature) to Node 2 and verify rejection."""
    forged_payload = {
        "sender_node_id": reporter_id,
        "report": {
            "id": f"forged-rep-{int(time.time())}",
            "chain": "solana",
            "subject": "ForgedSubject111111111111111111111111111111",
            "threat_type": "wallet_drainer",
            "severity": 95,
            "confidence": 0.99,
            "evidence": [],
            "reporter_id": reporter_id,
            "timestamp": int(time.time()),
            # Valid format (v1:<128 hex>) but cryptographically invalid signature bytes:
            "signature": "v1:" + ("00" * 64),
        },
    }
    ok, code, body, err = _call_api("POST", 2, "/api/v1/peers/reports", forged_payload)
    st.session_state["step7_result"] = {
        "accepted": ok,
        "http_status": code,
        "body": body,
        "message": err,
    }
    if not ok and 400 <= code < 500:
        return True, f"Forged report properly rejected with HTTP {code}."
    return False, f"Unexpected response for forged report: HTTP {code} ({body})"


# ---------------------------------------------------------------------------
# Main Page Layout
# ---------------------------------------------------------------------------


def main() -> None:
    """Renders the Demo Control Center page."""
    st.set_page_config(page_title="Vaultix Demo Control Center", layout="wide")
    st.title("Vaultix Demo Control Center (3-Node P2P Demo)")

    # 1. Data-source mode banner & switch
    mode = st.radio(
        "Data Source Mode",
        options=["Replay (offline fixtures)", "Live devnet"],
        horizontal=True,
        help="Replay mode uses local recorded Solana fixtures (no internet/faucet needed). Live devnet hits api.devnet.solana.com.",
    )
    is_replay = mode.startswith("Replay")
    active_rpc_url = MOCK_RPC_URL if is_replay else DEVNET_RPC_URL

    if is_replay:
        st.info(
            f"**ACTIVE MODE: REPLAY (OFFLINE FIXTURES)** — Mock Solana RPC at `{MOCK_RPC_URL}` "
            f"(running: `{is_mock_rpc_running()}`)."
        )
    else:
        st.warning(f"**ACTIVE MODE: LIVE DEVNET** — Nodes query `{DEVNET_RPC_URL}`.")

    # -----------------------------------------------------------------------
    # Section 1: Status Panel
    # -----------------------------------------------------------------------
    st.header("1. Node Status Panel")
    statuses, duplicates = all_nodes_health()

    if duplicates:
        st.error(
            f"DUPLICATE NODE ID DETECTED: {', '.join(duplicates)}! "
            "Two nodes are sharing the same Ed25519 key file. Click 'Reset Demo' (uncheck Keep Keys) and 'Setup Nodes'."
        )

    cols = st.columns(3)
    for idx, st_info in enumerate(statuses):
        with cols[idx]:
            n = st_info["node"]
            healthy = st_info["healthy"]
            badge = "UP" if healthy else "DOWN"
            st.subheader(f"Node {n} — {badge}")
            st.caption(f"Port: `{st_info['port']}` | PID: `{st_info['pid']}`")
            st.text(f"Node ID: {st_info['node_id'] or 'N/A'}")
            st.text(f"Peers: {st_info['peer_count'] if st_info['peer_count'] is not None else 'N/A'}")
            if st_info["error"] and not healthy:
                st.caption(f"Status detail: {st_info['error']}")
            if st.button(f"Restart Node {n}", key=f"restart_{n}"):
                ok, msg = restart_node(n)
                (st.success if ok else st.error)(msg)
                st.rerun()

    # -----------------------------------------------------------------------
    # Section 2: Setup Controls
    # -----------------------------------------------------------------------
    st.header("2. Setup & Lifecycle Controls")
    c1, c2, c3, c4, c5 = st.columns(5)

    with c1:
        if st.button("1. Setup Nodes", use_container_width=True):
            ws_url = "ws://127.0.0.1:8900" if is_replay else "wss://api.devnet.solana.com"
            setup_nodes(rpc_url=active_rpc_url, ws_url=ws_url)
            st.session_state["ctrl_msg"] = (
                "success",
                f"Configured demo_nodes/node1..3 with RPC={active_rpc_url}.",
            )
            st.rerun()

    with c2:
        if st.button("2. Build Binary", use_container_width=True):
            with st.spinner("Running `cargo build -p vaultix-api`..."):
                ok, out = build_binary()
            st.session_state["build_output"] = out
            st.session_state["ctrl_msg"] = (
                "success" if ok else "error",
                "Build succeeded!" if ok else "Build failed — see output below.",
            )

    with c3:
        if st.button("3. Start All", use_container_width=True):
            ws_url = "ws://127.0.0.1:8900" if is_replay else "wss://api.devnet.solana.com"
            update_nodes_rpc_url(active_rpc_url, ws_url=ws_url)
            if is_replay:
                ok_rpc, msg_rpc = start_mock_rpc()
                if not ok_rpc:
                    st.session_state["ctrl_msg"] = ("error", msg_rpc)
                    st.rerun()
            ok, msgs = start_all()
            st.session_state["ctrl_msg"] = ("success" if ok else "error", " | ".join(msgs))
            st.rerun()

    with c4:
        if st.button("Stop All", use_container_width=True):
            msgs = stop_all()
            _, rpc_msg = stop_mock_rpc()
            msgs.append(rpc_msg)
            st.session_state["ctrl_msg"] = ("info", " | ".join(msgs))
            st.rerun()

    with c5:
        keep_keys = st.checkbox("Keep Ed25519 keys on reset", value=True)
        if st.button("Reset Demo", use_container_width=True):
            msgs = reset_demo(keep_keys=keep_keys)
            stop_mock_rpc()
            for k in list(st.session_state.keys()):
                if k.startswith("step") or k.startswith("demo_"):
                    del st.session_state[k]
            st.session_state["ctrl_msg"] = ("info", " | ".join(msgs))
            st.rerun()

    if "ctrl_msg" in st.session_state:
        kind, text = st.session_state["ctrl_msg"]
        getattr(st, kind)(text)

    if "build_output" in st.session_state:
        with st.expander("Cargo Build Output", expanded=False):
            st.code(st.session_state["build_output"], language="text")

    with st.expander("Node Logs (tail)", expanded=False):
        log_node = st.selectbox("Select node log", [1, 2, 3], key="log_node_select")
        if st.button("Refresh Log"):
            pass
        st.code(read_node_log(log_node, lines=60), language="text")

    # -----------------------------------------------------------------------
    # Section 3: Scam Staging (Devnet) & Fixtures
    # -----------------------------------------------------------------------
    st.header("3. Scam Staging & Fixtures")
    demo_data = _active_demo_data("Live devnet" if not is_replay else "Replay")

    sc1, sc2 = st.columns(2)
    with sc1:
        if st.button("Stage Scam on Devnet (requires internet)", use_container_width=True):
            status_box = st.empty()
            ok, data, msg = stage_devnet_demo(on_status=lambda m: status_box.info(m))
            if ok:
                st.success(msg)
                demo_data = data
            else:
                st.error(msg)
                if data:
                    st.json(data)

    with sc2:
        if st.button("Record Devnet Signatures into Replay Fixtures", use_container_width=True):
            ok, msg = record_fixtures(
                clean_sig=demo_data.get("clean_tx_signature", ""),
                delegate_sig=demo_data.get("delegate_tx_signature", ""),
                drain_sig=demo_data.get("drain_tx_signature", ""),
            )
            (st.success if ok else st.error)(msg)

    with st.expander("Active Demo Addresses & Signatures", expanded=False):
        st.json(demo_data)

    # -----------------------------------------------------------------------
    # Section 4: Guided Demo Flow (Steps 1–7)
    # -----------------------------------------------------------------------
    st.header("4. Guided Demo Flow")

    clean_sig = demo_data.get("clean_tx_signature", "")
    scam_sig = demo_data.get("delegate_tx_signature", "")

    if st.button("Run Full Demo Automatically (Steps 1-7)", type="primary"):
        progress = st.progress(0, text="Starting automated demo...")
        steps_seq = [
            ("Step 1: Assess clean tx on Node 1", lambda: _run_step_1(clean_sig)),
            ("Step 2: Assess scam delegation tx on Node 1", lambda: _run_step_2(scam_sig)),
            (
                "Step 3: Check Node 2 & 3 received report",
                lambda: _run_step_3(st.session_state["demo_report_id"]),
            ),
            (
                "Step 4: Confirm from Node 2 & Node 3",
                lambda: _run_step_4(st.session_state["demo_report_id"]),
            ),
            (
                "Step 5: Check Node 1 status & reputation",
                lambda: _run_step_5(
                    st.session_state["demo_report_id"], st.session_state["demo_reporter_id"]
                ),
            ),
            ("Step 6: Re-assess scam tx (Before vs After)", lambda: _run_step_6(scam_sig)),
            (
                "Step 7: Send forged report (rejection check)",
                lambda: _run_step_7(st.session_state["demo_reporter_id"]),
            ),
        ]
        for idx, (label, fn) in enumerate(steps_seq, start=1):
            progress.progress((idx - 1) / len(steps_seq), text=label)
            ok, msg = fn()
            if not ok:
                st.error(f"Stopped at {label}: {msg}")
                break
            time.sleep(0.4)
        else:
            progress.progress(1.0, text="Full demo completed!")
            st.success("All 7 steps completed successfully!")

    # Step 1
    if st.button("Step 1: Assess Clean Transaction on Node 1"):
        ok, msg = _run_step_1(clean_sig)
        (st.success if ok else st.error)(msg)
    if "step1_result" in st.session_state:
        r1 = st.session_state["step1_result"]
        ra1 = r1.get("risk_assessment", {})
        st.write(
            f"**Result:** Score `{ra1.get('risk_score')}/100` — Risk Level: **{ra1.get('risk_level')}** "
            f"| Reasons: {', '.join(ra1.get('reasons', []))}"
        )
        with st.expander("Step 1 Raw JSON"):
            st.json(r1)

    # Step 2
    if st.button("Step 2: Assess Scam Delegation Transaction on Node 1"):
        ok, msg = _run_step_2(scam_sig)
        (st.success if ok else st.error)(msg)
    if "step2_result" in st.session_state:
        r2 = st.session_state["step2_result"]
        ra2 = r2.get("risk_assessment", {})
        rep2 = r2.get("threat_report") or {}
        st.write(
            f"**Result:** Score `{ra2.get('risk_score')}/100` — Risk Level: **{ra2.get('risk_level')}** "
            f"| Report ID: `{rep2.get('id')}` | Peers Notified: `{r2.get('peers_notified')}`"
        )
        st.write(f"**Contributing factors:** {', '.join(ra2.get('reasons', []))}")
        with st.expander("Step 2 Raw JSON"):
            st.json(r2)

    # Step 3
    if st.button("Step 3: Check Node 2 & Node 3 Received Report"):
        rid = st.session_state.get("demo_report_id", "")
        if not rid:
            st.error("Run Step 2 first so a report ID exists.")
        else:
            ok, msg = _run_step_3(rid)
            (st.success if ok else st.error)(msg)
    if "step3_result" in st.session_state:
        r3 = st.session_state["step3_result"]
        st.write(
            f"**Node 2:** status=`{r3['node2'].get('status')}`, reporter=`{r3['node2'].get('origin_node_id')}` | "
            f"**Node 3:** status=`{r3['node3'].get('status')}`, reporter=`{r3['node3'].get('origin_node_id')}`"
        )
        with st.expander("Step 3 Raw JSON"):
            st.json(r3)

    # Step 4
    if st.button("Step 4: Confirm Report from Node 2 & Node 3"):
        rid = st.session_state.get("demo_report_id", "")
        if not rid:
            st.error("Run Step 2 first.")
        else:
            ok, msg = _run_step_4(rid)
            (st.success if ok else st.error)(msg)
    if "step4_result" in st.session_state:
        with st.expander("Step 4 Raw JSON"):
            st.json(st.session_state["step4_result"])

    # Step 5
    if st.button("Step 5: Show Report Status & Reputation on Node 1"):
        rid = st.session_state.get("demo_report_id", "")
        rep_id = st.session_state.get("demo_reporter_id", "")
        if not rid or not rep_id:
            st.error("Run Step 2 first.")
        else:
            ok, msg = _run_step_5(rid, rep_id)
            (st.success if ok else st.error)(msg)
    if "step5_result" in st.session_state:
        r5 = st.session_state["step5_result"]
        rep_after = r5["reputation"]
        rep_before = st.session_state.get("step2_rep_before", {})
        st.write(
            f"**Report Status on Node 1:** `{r5['report'].get('status')}` | "
            f"**Node 1 Reputation Score:** `{rep_before.get('score', '1.00')}` -> **`{rep_after.get('score'):.2f}`** "
            f"(corroborated={rep_after.get('corroborated')})"
        )
        with st.expander("Step 5 Raw JSON"):
            st.json(r5)

    # Step 6
    if st.button("Step 6: Re-assess Scam Tx on Node 1 (Before vs After)"):
        ok, msg = _run_step_6(scam_sig)
        (st.success if ok else st.error)(msg)
    if "step6_result" in st.session_state and "step2_result" in st.session_state:
        before = st.session_state["step2_result"]
        after = st.session_state["step6_result"]
        r5 = st.session_state.get("step5_result", {})
        b_col, a_col = st.columns(2)
        with b_col:
            st.markdown("**BEFORE Confirmations**")
            st.write(f"- Risk Score: `{before['risk_assessment']['risk_score']}` ({before['risk_assessment']['risk_level']})")
            st.write(f"- Prior Threat Reports: `{len(before.get('prior_threat_reports', []))}`")
            st.write("- Report Status: `pending`")
        with a_col:
            st.markdown("**AFTER Confirmations**")
            st.write(f"- Risk Score: `{after['risk_assessment']['risk_score']}` ({after['risk_assessment']['risk_level']})")
            st.write(f"- Prior Threat Reports: `{len(after.get('prior_threat_reports', []))}`")
            st.write(f"- Report Status: `{r5.get('report', {}).get('status', 'confirmed')}`")
        with st.expander("Step 6 Raw JSON"):
            st.json(after)

    # Step 7 (Bonus)
    if st.button("Step 7 (Bonus): Send Forged Report (Invalid Signature)"):
        rep_id = st.session_state.get("demo_reporter_id") or (
            statuses[0]["node_id"] if statuses[0].get("node_id") else ""
        )
        if not rep_id:
            st.error("Start Node 1 first so we have a valid peer node_id to impersonate.")
        else:
            ok, msg = _run_step_7(str(rep_id))
            (st.success if ok else st.error)(msg)
    if "step7_result" in st.session_state:
        r7 = st.session_state["step7_result"]
        st.write(
            f"**Forged Report Outcome:** Rejected=`{not r7['accepted']}` | "
            f"HTTP Status=`{r7['http_status']}` | Reason: `{r7['message']}`"
        )
        with st.expander("Step 7 Raw JSON"):
            st.json(r7)


if __name__ == "__main__":
    main()
