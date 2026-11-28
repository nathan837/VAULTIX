# Vaultix Security Monitoring Dashboard

Initial Streamlit dashboard (PRD §5.7 & §8) for interacting with the Vaultix node API.

## Setup & Run

1. Start the Vaultix API server from the workspace root:

   ```bash
   cargo run -p vaultix-api
   ```

2. Install Python dependencies and launch Streamlit:

   ```bash
   pip install -r dashboard/requirements.txt
   streamlit run dashboard/app.py
   ```

## Submit a Report From the UI

1. Open the dashboard URL printed by Streamlit (usually `http://localhost:8501`).
2. Leave **Vaultix API URL** as `http://127.0.0.1:8080` and click **Check Node Status**.
3. Open the **Submit Report** tab.
4. Enter a subject, choose a threat type, and set severity/confidence.
5. Add one evidence description. Optional supporting data must be a JSON object or array.
6. Click **Sign and submit report**.

The node replaces the reporter with its own cryptographic node ID and signs the
report automatically. A successful response looks like:

```json
{
  "report_id": "rep-ui-1700000000",
  "outcome": "stored",
  "peers_notified": 0
}
```

Change the **Report ID** before submitting another report; reusing an ID returns
`duplicate`. Copy the returned `report_id` into **Report & Observations** to
inspect it.

## Dashboard Tests

```bash
python3 -m unittest discover -s dashboard/tests -v
```

The UI tests use Streamlit's `AppTest` and mock the API call, so no running node
is required.
