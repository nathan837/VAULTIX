"""Vaultix Security Monitoring Dashboard (Streamlit MVP)."""

import os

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

DEFAULT_API_URL = os.getenv("VAULTIX_API_URL", "http://127.0.0.1:8080")


def build_headers(api_key: str) -> dict:
    """Builds optional API key authentication headers."""
    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["x-api-key"] = api_key.strip()
    return headers


def display_api_result(result: api_client.ApiResult, success_message: str) -> None:
    """Shows a normalized API result as a Streamlit alert and JSON body."""
    if result.ok:
        st.success(success_message)
    else:
        status = result.status_code if result.status_code else "no response"
        st.error(f"The node rejected the request (HTTP {status}).")

    if result.body is not None:
        st.json(result.body)
    elif result.text:
        st.code(result.text)


def main() -> None:
    """Renders the Vaultix Streamlit monitoring dashboard."""
    st.set_page_config(page_title="Vaultix Security Dashboard", layout="wide")
    st.title("Vaultix — Solana Fraud Intelligence & Risk Assessment")

    if "node_profiles" not in st.session_state:
        st.session_state.node_profiles = default_profiles(DEFAULT_API_URL)
    if "active_node_profile" not in st.session_state:
        st.session_state.active_node_profile = DEFAULT_PROFILE_NAME
    if "submit_report_id" not in st.session_state:
        st.session_state.submit_report_id = new_report_id()

    profile_flash = st.session_state.get("node_profile_flash")
    if profile_flash:
        st.sidebar.success(profile_flash)
        del st.session_state["node_profile_flash"]

    with st.sidebar:
        st.header("Node Connection")
        profile_names = list(st.session_state.node_profiles.keys())
        active_name = st.selectbox(
            "Active Node", options=profile_names, key="active_node_profile"
        )
        if active_name not in st.session_state.node_profiles:
            active_name = profile_names[0]
            st.session_state.active_node_profile = active_name

        active_profile = st.session_state.node_profiles[active_name]
        api_url = normalize_url(
            st.text_input("Vaultix API URL", value=active_profile["api_url"])
        )
        api_key = st.text_input(
            "API Key (optional)", value=active_profile["api_key"], type="password"
        )
        active_profile["api_url"] = api_url
        active_profile["api_key"] = api_key
        st.caption(f"Using **{active_name}** → `{api_url}`")

        if st.button("Check Node Status"):
            result = api_client.get_json(
                f"{api_url}/api/v1/node/status",
                headers=build_headers(api_key),
                timeout=10,
            )
            display_api_result(result, f"{active_name} is reachable.")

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
                add_clicked = st.form_submit_button("Save node", key="add_node_button")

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

    tab_submit, tab_tx, tab_wallet, tab_sim, tab_threats, tab_intel, tab_rep = st.tabs(
        [
            "Submit Report",
            "Transaction Assessment",
            "Wallet Investigation",
            "Pre-Tx Simulation",
            "Stored Threat Reports",
            "Report & Observations",
            "Node Reputation",
        ]
    )

    with tab_submit:
        st.subheader("Create a Threat Report")
        st.caption(
            "Think of this as a short security note. Your node signs it for you — "
            "you do not need a wallet, a private key, or a blockchain connection."
        )
        st.info(
            "The active node replaces the reporter with its own cryptographic ID, "
            "so reports always have a verifiable author."
        )

        with st.form("submit_report_form"):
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
            evidence_type = st.selectbox(
                "Evidence type", options=EVIDENCE_TYPES, key="submit_evidence_type"
            )
            description = st.text_area(
                "What did you observe?",
                key="submit_evidence_description",
                placeholder="This address was promoted in a fake support message.",
            )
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
            submitted = st.form_submit_button(
                "Sign and submit report", key="submit_report_button"
            )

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
                display_api_result(result, "Report signed, validated, and submitted.")

    with tab_tx:
        sig = st.text_input("Transaction Signature (Base58)")
        if st.button("Assess Transaction") and sig.strip():
            resp = requests.post(
                f"{api_url}/api/v1/assess/transaction",
                headers=build_headers(api_key),
                json={"signature": sig.strip()},
                timeout=20,
            )
            st.json(resp.json())

    with tab_wallet:
        addr = st.text_input("Wallet Address (Base58)")
        limit = st.slider("Recent Signatures Limit", min_value=1, max_value=25, value=10)
        if st.button("Assess Wallet") and addr.strip():
            resp = requests.post(
                f"{api_url}/api/v1/assess/wallet",
                headers=build_headers(api_key),
                json={"address": addr.strip(), "limit": limit},
                timeout=25,
            )
            st.json(resp.json())

    with tab_sim:
        raw_tx = st.text_area("Unsigned Serialized Transaction (Base64)")
        if st.button("Simulate Transaction") and raw_tx.strip():
            resp = requests.post(
                f"{api_url}/api/v1/assess/simulate",
                headers=build_headers(api_key),
                json={"encoded_transaction": raw_tx.strip()},
                timeout=15,
            )
            st.json(resp.json())

    with tab_threats:
        query_addr = st.text_input("Subject Address or Signature")
        if st.button("Query Threat Reports") and query_addr.strip():
            resp = requests.get(
                f"{api_url}/api/v1/threats/{query_addr.strip()}",
                headers=build_headers(api_key),
                timeout=10,
            )
            st.json(resp.json())

    with tab_intel:
        report_id = st.text_input(
            "Report ID (e.g. rep-tx-...)", key="observe_report_id"
        )
        col_fetch, col_obs = st.columns(2)
        with col_fetch:
            if st.button("Get Report Details") and report_id.strip():
                resp = requests.get(
                    f"{api_url}/api/v1/reports/{report_id.strip()}",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                st.json(resp.json())
        with col_obs:
            if st.button("List Observations") and report_id.strip():
                resp = requests.get(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/observations",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                st.json(resp.json())

        st.subheader("Submit Independent Observation")
        evidence_text = st.text_area(
            "Evidence lines (one per line)", key="observe_evidence_text"
        )
        evidence_list = [
            line.strip() for line in evidence_text.splitlines() if line.strip()
        ]
        col_confirm, col_dispute = st.columns(2)
        with col_confirm:
            if st.button("Confirm Report", key="confirm_report_button") and report_id.strip():
                result = api_client.post_json(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/confirm",
                    headers=build_headers(api_key),
                    payload={"evidence": evidence_list},
                    timeout=15,
                )
                display_api_result(result, "Confirmation recorded.")
        with col_dispute:
            if st.button("Dispute Report", key="dispute_report_button") and report_id.strip():
                result = api_client.post_json(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/dispute",
                    headers=build_headers(api_key),
                    payload={"evidence": evidence_list},
                    timeout=15,
                )
                display_api_result(result, "Dispute recorded.")

    with tab_rep:
        node_id = st.text_input("Cryptographic Node ID (ed25519:<hex>)")
        if st.button("Check Reputation") and node_id.strip():
            resp = requests.get(
                f"{api_url}/api/v1/reputation/{node_id.strip()}",
                headers=build_headers(api_key),
                timeout=10,
            )
            st.json(resp.json())


if __name__ == "__main__":
    main()
