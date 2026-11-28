"""Vaultix Security Monitoring Dashboard (Streamlit MVP)."""

import os
import requests
import streamlit as st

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

    tab_tx, tab_wallet, tab_sim, tab_threats, tab_intel, tab_rep = st.tabs(
        [
            "Transaction Assessment",
            "Wallet Investigation",
            "Pre-Tx Simulation",
            "Stored Threat Reports",
            "Report & Observations",
            "Node Reputation",
        ]
    )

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
