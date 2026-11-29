"""Vaultix Security Monitoring Dashboard (Streamlit MVP)."""

import os

import requests
import streamlit as st

import api_client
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


def main() -> None:
    """Renders the Vaultix Streamlit monitoring dashboard."""
    st.set_page_config(page_title="Vaultix Security Dashboard", layout="wide")
    st.title("Vaultix — Solana Fraud Intelligence & Risk Assessment")

    if "submit_report_id" not in st.session_state:
        st.session_state.submit_report_id = new_report_id()

    with st.sidebar:
        st.header("Node Connection")
        api_url = st.text_input("Vaultix API URL", value=DEFAULT_API_URL).rstrip("/")
        api_key = st.text_input("API Key (optional)", type="password")
        if st.button("Check Node Status"):
            try:
                resp = requests.get(
                    f"{api_url}/api/v1/node/status",
                    headers=build_headers(api_key),
                    timeout=10,
                )
                st.json(resp.json())
            except Exception as exc:
                st.error(f"Connection failed: {exc}")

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
            "The node replaces the reporter with its own cryptographic ID, so reports "
            "always have a verifiable author."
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

                if result.ok:
                    st.success("Report signed, validated, and submitted.")
                    if result.body is not None:
                        st.json(result.body)
                    else:
                        st.code(result.text)
                else:
                    status = result.status_code if result.status_code else "no response"
                    st.error(f"The node rejected the report (HTTP {status}).")
                    if result.body is not None:
                        st.json(result.body)
                    elif result.text:
                        st.code(result.text)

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
        report_id = st.text_input("Report ID (e.g. rep-tx-...)")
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
        evidence_text = st.text_area("Evidence lines (one per line)")
        col_confirm, col_dispute = st.columns(2)
        evidence_list = [line.strip() for line in evidence_text.splitlines() if line.strip()]
        with col_confirm:
            if st.button("Confirm Report") and report_id.strip():
                resp = requests.post(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/confirm",
                    headers=build_headers(api_key),
                    json={"evidence": evidence_list},
                    timeout=15,
                )
                st.json(resp.json())
        with col_dispute:
            if st.button("Dispute Report") and report_id.strip():
                resp = requests.post(
                    f"{api_url}/api/v1/reports/{report_id.strip()}/dispute",
                    headers=build_headers(api_key),
                    json={"evidence": evidence_list},
                    timeout=15,
                )
                st.json(resp.json())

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
