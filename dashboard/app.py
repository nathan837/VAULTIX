"""Vaultix Security Monitoring Dashboard (Streamlit MVP)."""

import os
from typing import Any, Dict, Tuple

import requests
import streamlit as st

import api_client
from node_profiles import (
    DEFAULT_PROFILE_NAME,
    add_profile,
    default_profiles,
    normalize_url,
)
from report_payload import (
    EVIDENCE_TYPES,
    THREAT_TYPES,
    build_report_payload,
    new_report_id,
    parse_supporting_data,
)
from signer_gate import evaluate_signer_gate
from ui import (
    HERO_HTML,
    decision_style,
    severity_style,
    short_node_id,
    status_style,
)

DEFAULT_API_URL = os.getenv("VAULTIX_API_URL", "http://127.0.0.1:8080")


def build_headers(api_key: str) -> dict:
    """Builds optional API key authentication headers."""
    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["x-api-key"] = api_key.strip()
    return headers


def display_api_result(
    result: api_client.ApiResult,
    success_message: str,
    *,
    toast: bool = True,
) -> None:
    """Shows a normalized API result as an alert, toast, and JSON body."""
    if result.ok:
        st.success(success_message)
        if toast:
            st.toast(success_message, icon=":material/check_circle:")
    else:
        status = result.status_code if result.status_code else "no response"
        st.error(f"The node rejected the request (HTTP {status}).")
        if toast:
            st.toast("Request failed — check the details below.", icon=":material/error:")

    if result.body is not None:
        st.json(result.body)
    elif result.text:
        st.code(result.text)


def render_sidebar() -> Tuple[str, str, str]:
    """Renders node profile controls and returns the active connection."""
    profile_flash = st.session_state.get("node_profile_flash")
    if profile_flash:
        st.sidebar.success(profile_flash)
        del st.session_state["node_profile_flash"]

    with st.sidebar:
        st.header("Node connection")
        profile_names = list(st.session_state.node_profiles.keys())
        active_name = st.selectbox(
            "Active Node", options=profile_names, key="active_node_profile"
        )
        if active_name not in st.session_state.node_profiles:
            active_name = profile_names[0]
            st.session_state.active_node_profile = active_name

        if st.session_state.get("status_profile") != active_name:
            st.session_state.node_status = None
            st.session_state.report_details = None
            st.session_state.simulation_result = None
            st.session_state.demo_signing_allowed = None
            st.session_state.demo_signing_message = ""
            st.session_state.status_profile = active_name

        active_profile = st.session_state.node_profiles[active_name]
        api_url = normalize_url(
            st.text_input("Vaultix API URL", value=active_profile["api_url"])
        )
        api_key = st.text_input(
            "API Key (optional)", value=active_profile["api_key"], type="password"
        )
        active_profile["api_url"] = api_url
        active_profile["api_key"] = api_key

        st.badge(active_name, color="violet", icon=":material/dns:")
        st.caption(f"Target: `{api_url}`")

        if st.button(
            "Check node status",
            key="check_node_status_button",
            icon=":material/monitor_heart:",
            width="stretch",
        ):
            result = api_client.get_json(
                f"{api_url}/api/v1/node/status",
                headers=build_headers(api_key),
                timeout=10,
            )
            if result.ok and isinstance(result.body, dict):
                st.session_state.node_status = result.body
                st.toast(f"{active_name} is online", icon=":material/check_circle:")
            else:
                st.session_state.node_status = None
                display_api_result(result, "", toast=False)

        with st.expander("Add another node"):
            with st.form("add_node_profile_form"):
                new_name = st.text_input(
                    "Node name",
                    key="new_node_name",
                    placeholder="Node B",
                )
                new_url = st.text_input(
                    "Node API URL",
                    value="http://127.0.0.1:8081",
                    key="new_node_url",
                )
                new_key = st.text_input(
                    "API Key (optional)",
                    type="password",
                    key="new_node_api_key",
                )
                add_clicked = st.form_submit_button(
                    "Save node",
                    key="add_node_button",
                    type="primary",
                    icon=":material/add:",
                    width="stretch",
                )

            if add_clicked:
                updated_profiles, error = add_profile(
                    st.session_state.node_profiles,
                    new_name,
                    new_url,
                    new_key,
                )
                if error:
                    st.error(error)
                else:
                    st.session_state.node_profiles = updated_profiles
                    st.session_state.node_profile_flash = (
                        f"Added '{new_name.strip()}'. Choose it in Active Node."
                    )
                    st.rerun()

    return active_name, api_url, api_key


def render_header(active_name: str, api_url: str, node_status: Dict[str, Any] | None):
    """Renders the hero banner and live node status cards."""
    st.html(HERO_HTML)

    with st.container(border=True):
        left, peers, schema, identity = st.columns([2.2, 1, 1, 1.5])
        left.markdown("**Active node**")
        left.caption(f"`{active_name}` · `{api_url}`")
        peers.metric("Peers", node_status.get("peer_count", "—") if node_status else "—")
        schema.metric(
            "Schema", node_status.get("schema_version", "—") if node_status else "—"
        )
        identity.metric(
            "Node ID",
            short_node_id(node_status.get("node_id")) if node_status else "—",
        )

        if node_status:
            state = str(node_status.get("status", "unknown"))
            color, icon, description = status_style(state)
            st.badge(state.upper(), color=color, icon=icon, help=description)
        else:
            st.badge(
                "Status not checked",
                color="gray",
                icon=":material/help:",
                help="Use Check node status in the sidebar.",
            )


def render_submit_tab(api_url: str, api_key: str) -> None:
    """Renders the report submission form."""
    st.subheader("Submit a report")
    st.caption(
        "Think of this as a short security note. The active node signs it for you — "
        "no wallet or private key is needed here."
    )

    with st.container(border=True):
        with st.form("submit_report_form"):
            left, right = st.columns(2)
            with left:
                st.text_input(
                    "Report ID (change this for each new report)",
                    key="submit_report_id",
                    help="A unique label for this report. Reusing an ID returns `duplicate`.",
                )
                chain = st.selectbox("Chain", options=["solana"], key="submit_chain")
                subject = st.text_input(
                    "Wallet address, token mint, program ID, or transaction signature",
                    key="submit_subject",
                    placeholder="11111111111111111111111111111111",
                )
            with right:
                threat_type = st.selectbox(
                    "Threat type", options=THREAT_TYPES, key="submit_threat_type"
                )
                severity = st.slider(
                    "Severity (0 = low, 100 = critical)",
                    min_value=0,
                    max_value=100,
                    value=80,
                    key="submit_severity",
                )
                confidence = st.slider(
                    "Confidence (how sure you are)",
                    min_value=0.0,
                    max_value=1.0,
                    value=0.9,
                    step=0.05,
                    format="%.2f",
                    key="submit_confidence",
                )

            st.markdown("#### Evidence")
            evidence_left, evidence_right = st.columns(2)
            with evidence_left:
                evidence_type = st.selectbox(
                    "Evidence type", options=EVIDENCE_TYPES, key="submit_evidence_type"
                )
                description = st.text_area(
                    "What did you observe?",
                    key="submit_evidence_description",
                    placeholder="This address was promoted in a fake support message.",
                )
            with evidence_right:
                evidence_subject = st.text_input(
                    "Evidence subject (leave blank to use the report subject)",
                    key="submit_evidence_subject",
                )
                evidence_source = st.text_input(
                    "Evidence source",
                    value="vaultix-dashboard",
                    key="submit_evidence_source",
                )
                supporting_data_raw = st.text_area(
                    "Supporting data — optional JSON object or array",
                    key="submit_supporting_data",
                    placeholder='{"source_url": "https://example.com/report"}',
                )

            severity_label, severity_color = severity_style(severity)
            with st.container(horizontal=True, vertical_alignment="bottom"):
                submitted = st.form_submit_button(
                    "Sign and submit report",
                    key="submit_report_button",
                    type="primary",
                    icon=":material/bolt:",
                )
                st.badge(f"{severity_label} severity", color=severity_color)

        if submitted:
            problems = []
            if not st.session_state.submit_report_id.strip():
                problems.append("Report ID is required.")
            if not subject.strip():
                problems.append("Subject is required.")
            if not description.strip():
                problems.append("Evidence description is required.")

            supporting_data, supporting_data_error = parse_supporting_data(
                supporting_data_raw
            )
            if supporting_data_error:
                problems.append(supporting_data_error)

            if problems:
                for problem in problems:
                    st.error(problem)
            else:
                payload = build_report_payload(
                    report_id=st.session_state.submit_report_id,
                    chain=chain,
                    subject=subject,
                    threat_type=threat_type,
                    severity=severity,
                    confidence=confidence,
                    evidence_type=evidence_type,
                    description=description,
                    evidence_subject=evidence_subject,
                    evidence_source=evidence_source,
                    supporting_data=supporting_data,
                )
                result = api_client.post_json(
                    f"{api_url}/api/v1/reports",
                    headers=build_headers(api_key),
                    payload=payload,
                    timeout=15,
                )
                if result.ok:
                    st.caption("Use this ID to inspect the report below:")
                    st.code(st.session_state.submit_report_id)
                display_api_result(result, "Report signed, validated, and submitted.")


def render_simulation_result(body: Dict[str, Any]) -> None:
    """Renders the advisory pre-transaction decision returned by the API."""
    decision_raw = str(body.get("decision", ""))
    label, color, icon, description = decision_style(decision_raw)
    risk_score = body.get("risk_score", "—")
    risk_display = f"{risk_score}/100" if isinstance(risk_score, (int, float)) else "—"

    with st.container(border=True, key="simulation_decision"):
        metric_col, badge_col = st.columns([1, 2])
        metric_col.metric("Risk score", risk_display)
        with badge_col:
            st.caption("Decision")
            st.badge(label, color=color, icon=icon, help=description)

        reasons = body.get("reasons") or []
        if reasons:
            st.caption("Reasons")
            for reason in reasons:
                st.markdown(f"- {reason}")
        else:
            st.caption("No decision reasons were returned.")

        decision = decision_raw.strip().lower()
        if decision == "block":
            st.error("Do not sign this transaction. The node advises blocking it.")
        elif decision == "warn":
            st.warning("Review this transaction carefully before signing.")
        elif decision == "allow":
            st.success("No high-risk signals were found in the simulation.")

        st.caption(
            "Advisory only — a wallet or signing client must enforce this decision."
        )


def render_signer_gate() -> None:
    """Renders a local demo of a wallet refusing unsafe signatures."""
    body = st.session_state.get("simulation_result")
    decision = str(body.get("decision", "")).strip().lower() if isinstance(body, dict) else ""

    with st.container(border=True, key="demo_signer_gate"):
        st.subheader("Demo signer gate")
        st.caption(
            "This models what a wallet would do. It holds no private key and "
            "broadcasts no transaction."
        )

        if not isinstance(body, dict):
            st.caption("Run a simulation above to test the gate.")
            return

        reviewed = False
        if decision == "warn":
            reviewed = st.checkbox(
                "I reviewed the warning", key="review_simulation_warning"
            )

        if st.button(
            "Attempt to sign",
            key="demo_sign_button",
            icon=":material/key:",
            width="stretch",
        ):
            outcome = evaluate_signer_gate(body, reviewed_warning=reviewed)
            st.session_state.demo_signing_allowed = outcome.allowed
            st.session_state.demo_signing_message = outcome.message
            if outcome.allowed:
                st.success(outcome.message)
            else:
                st.error(outcome.message)
            st.caption(outcome.reason)

        last_message = st.session_state.get("demo_signing_message")
        if last_message:
            st.caption(f"Last gate result: {last_message}")


def render_blockchain_tabs(api_url: str, api_key: str) -> None:
    """Renders the RPC-backed assessment tabs."""
    tab_tx, tab_wallet, tab_sim, tab_threats = st.tabs(
        [
            "Transaction assessment",
            "Wallet investigation",
            "Pre-tx simulation",
            "Stored threats",
        ]
    )

    with tab_tx:
        st.info("This tab needs Solana RPC configured on the API node.")
        with st.container(border=True):
            sig = st.text_input("Transaction signature (Base58)")
            if st.button(
                "Assess transaction", icon=":material/search:", width="stretch"
            ) and sig.strip():
                resp = requests.post(
                    f"{api_url}/api/v1/assess/transaction",
                    headers=build_headers(api_key),
                    json={"signature": sig.strip()},
                    timeout=20,
                )
                st.json(resp.json())

    with tab_wallet:
        st.info("This tab needs Solana RPC configured on the API node.")
        with st.container(border=True):
            addr = st.text_input("Wallet address (Base58)")
            limit = st.slider(
                "Recent signatures limit", min_value=1, max_value=25, value=10
            )
            if st.button(
                "Assess wallet", icon=":material/account_balance_wallet:", width="stretch"
            ) and addr.strip():
                resp = requests.post(
                    f"{api_url}/api/v1/assess/wallet",
                    headers=build_headers(api_key),
                    json={"address": addr.strip(), "limit": limit},
                    timeout=25,
                )
                st.json(resp.json())

    with tab_sim:
        st.info(
            "This tab needs Solana RPC configured on the API node. The decision is "
            "advisory — a wallet must enforce it before signing."
        )
        with st.container(border=True):
            raw_tx = st.text_area(
                "Unsigned serialized transaction (Base64)", key="simulate_raw_tx"
            )
            if st.button(
                "Simulate transaction",
                key="simulate_transaction_button",
                icon=":material/play_arrow:",
                width="stretch",
            ) and raw_tx.strip():
                result = api_client.post_json(
                    f"{api_url}/api/v1/assess/simulate",
                    headers=build_headers(api_key),
                    payload={"encoded_transaction": raw_tx.strip()},
                    timeout=15,
                )
                if result.ok and isinstance(result.body, dict):
                    render_simulation_result(result.body)
                    st.json(result.body)
                    st.session_state.simulation_result = result.body
                    st.session_state.demo_signing_allowed = None
                    st.session_state.demo_signing_message = ""
                else:
                    display_api_result(result, "", toast=False)

        render_signer_gate()

    with tab_threats:
        with st.container(border=True):
            query_addr = st.text_input("Subject address or signature")
            if st.button(
                "Query threat reports",
                icon=":material/manage_search:",
                width="stretch",
            ) and query_addr.strip():
                resp = requests.get(
                    f"{api_url}/api/v1/threats/{query_addr.strip()}",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                st.json(resp.json())


def render_observations_tab(api_url: str, api_key: str) -> None:
    """Renders report lookup and independent observation actions."""
    st.subheader("Report and observations")
    st.caption("Switch the active node to submit an independent observation.")

    with st.container(border=True):
        report_id = st.text_input(
            "Report ID (e.g. rep-tx-...)",
            key="observe_report_id",
            icon=":material/fingerprint:",
        )
        with st.container(horizontal=True):
            if st.button(
                "Get report details",
                key="get_report_button",
                icon=":material/visibility:",
            ):
                result = api_client.get_json(
                    f"{api_url}/api/v1/reports/{report_id.strip()}",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                if result.ok and isinstance(result.body, dict):
                    st.session_state.report_details = result.body
                else:
                    st.session_state.report_details = None
                display_api_result(result, "Report loaded.", toast=False)
            if st.button(
                "List observations",
                key="list_observations_button",
                icon=":material/list:",
            ):
                result = api_client.get_json(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/observations",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                display_api_result(result, "Observations loaded.", toast=False)

        details = st.session_state.get("report_details")
        if isinstance(details, dict):
            state = str(details.get("status", "unknown"))
            color, icon, description = status_style(state)
            with st.container(horizontal=True):
                st.badge(state.upper(), color=color, icon=icon, help=description)
                is_valid = bool(details.get("signature_valid"))
                st.badge(
                    "Signature valid" if is_valid else "Signature invalid",
                    color="green" if is_valid else "red",
                    icon=":material/verified:" if is_valid else ":material/gpp_maybe:",
                )
            st.json(details)

    with st.container(border=True):
        st.markdown("#### Submit an independent observation")
        st.caption(
            "Use a different node profile than the report author. One observer is not "
            "enough to change the final status."
        )
        evidence_text = st.text_area(
            "Evidence lines (one per line)", key="observe_evidence_text"
        )
        evidence_list = [
            line.strip() for line in evidence_text.splitlines() if line.strip()
        ]
        with st.container(horizontal=True):
            confirm = st.button(
                "Confirm report",
                key="confirm_report_button",
                type="primary",
                icon=":material/thumb_up:",
            )
            dispute = st.button(
                "Dispute report",
                key="dispute_report_button",
                icon=":material/thumb_down:",
            )

        if confirm and report_id.strip():
            result = api_client.post_json(
                f"{api_url}/api/v1/reports/{report_id.strip()}/confirm",
                headers=build_headers(api_key),
                payload={"evidence": evidence_list},
                timeout=15,
            )
            display_api_result(result, "Confirmation recorded.")
        if dispute and report_id.strip():
            result = api_client.post_json(
                f"{api_url}/api/v1/reports/{report_id.strip()}/dispute",
                headers=build_headers(api_key),
                payload={"evidence": evidence_list},
                timeout=15,
            )
            display_api_result(result, "Dispute recorded.")


def render_reputation_tab(api_url: str, api_key: str) -> None:
    """Renders the reputation lookup card."""
    st.subheader("Node reputation")
    with st.container(border=True):
        node_id = st.text_input(
            "Cryptographic node ID (ed25519:<hex>)",
            icon=":material/id_card:",
        )
        if st.button(
            "Check reputation",
            icon=":material/leaderboard:",
            width="stretch",
        ) and node_id.strip():
            resp = requests.get(
                f"{api_url}/api/v1/reputation/{node_id.strip()}",
                headers=build_headers(api_key),
                timeout=10,
            )
            st.json(resp.json())


def main() -> None:
    """Renders the Vaultix Streamlit monitoring dashboard."""
    st.set_page_config(
        page_title="Vaultix — Threat Intelligence",
        layout="wide",
    )
    st.title("Vaultix")

    if "node_profiles" not in st.session_state:
        st.session_state.node_profiles = default_profiles(DEFAULT_API_URL)
    if "active_node_profile" not in st.session_state:
        st.session_state.active_node_profile = DEFAULT_PROFILE_NAME
    if "submit_report_id" not in st.session_state:
        st.session_state.submit_report_id = new_report_id()
    if "node_status" not in st.session_state:
        st.session_state.node_status = None
    if "report_details" not in st.session_state:
        st.session_state.report_details = None
    if "simulation_result" not in st.session_state:
        st.session_state.simulation_result = None
    if "demo_signing_allowed" not in st.session_state:
        st.session_state.demo_signing_allowed = None
    if "demo_signing_message" not in st.session_state:
        st.session_state.demo_signing_message = ""
    if "status_profile" not in st.session_state:
        st.session_state.status_profile = st.session_state.active_node_profile

    active_name, api_url, api_key = render_sidebar()
    render_header(active_name, api_url, st.session_state.node_status)

    tab_submit, tab_assess, tab_intel, tab_rep = st.tabs(
        [
            "Submit report",
            "Assessments",
            "Report and observations",
            "Node reputation",
        ]
    )

    with tab_submit:
        render_submit_tab(api_url, api_key)

    with tab_assess:
        render_blockchain_tabs(api_url, api_key)

    with tab_intel:
        render_observations_tab(api_url, api_key)

    with tab_rep:
        render_reputation_tab(api_url, api_key)


if __name__ == "__main__":
    main()
