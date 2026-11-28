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
