# Vaultix Security Monitoring Dashboard

Initial Streamlit dashboard (PRD §5.7 & §8) for interacting with the Vaultix node API.
The UI uses a dark Solana-inspired theme from `.streamlit/config.toml`, so start
Streamlit from the repository root.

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

## Check a transaction before signing

Open **Assessments → Pre-tx simulation**, paste a Base64-encoded unsigned Solana
transaction, and click **Simulate transaction**. The API returns:

- `decision`: `allow`, `warn`, or `block`
- `risk_score`: `0–100`
- `blocked`: `true` only for `block`
- `reasons`: the signals behind the score

The dashboard shows the decision as a badge and explains it in plain language.
Below it, the **Demo signer gate** models what a wallet would do:

- `block`: signing is refused immediately.
- `warn`: signing waits until you acknowledge the warning.
- `allow`: signing is approved.

This is **demo enforcement only**: the dashboard does not hold a wallet private
key and cannot stop a transaction by itself. A real wallet or signing client
must call the same endpoint before signing and refuse to sign when `decision` is
`block`.

## Test Confirmations From Two Nodes

The sidebar has an **Active Node** switcher. Use **Add another node** to save a
second profile. Profiles and API keys stay in memory only; nothing is written to
disk.

Start two local nodes with separate databases and keys:

```bash
# Node A
env \
  VAULTIX_PORT=8080 \
  DATABASE_URL='sqlite://vaultix-a.db?mode=rwc' \
  VAULTIX_NODE_KEY_FILE=keys/node-a.key \
  VAULTIX_NODE_ID=node-a-display \
  cargo run -p vaultix-api
```

```bash
# Node B
env \
  VAULTIX_PORT=8081 \
  DATABASE_URL='sqlite://vaultix-b.db?mode=rwc' \
  VAULTIX_NODE_KEY_FILE=keys/node-b.key \
  VAULTIX_NODE_ID=node-b-display \
  cargo run -p vaultix-api
```

Add both URLs in the dashboard sidebar:

- `local` → `http://127.0.0.1:8080`
- `Node B` → `http://127.0.0.1:8081`

Then:

1. Select **local**, submit a report, and copy its `report_id`.
2. Select **Node B**, open **Report & Observations**, paste the report ID, and
   click **Confirm Report** or **Dispute Report**.
3. Switch back to **local** and click **Get Report Details**.

For observations to propagate between nodes, restart them with matching
`VAULTIX_PEERS` entries from `/api/v1/node/status`. One independent observer is
enough to see an observation; reaching `confirmed` or `disputed` needs multiple
independent observers.

## Dashboard Tests

```bash
python3 -m unittest discover -s dashboard/tests -v
```

The UI tests use Streamlit's `AppTest` and mock the API call, so no running node
is required.

## Demo Control Center

The **Demo Control Center** (`dashboard/pages/1_Demo_Control_Center.py`) lets you run a full 3-node Vaultix P2P fraud-intelligence demo directly from the Streamlit sidebar without running manual terminal commands.

### Prerequisites

- **Rust & Cargo** installed and on `PATH` (`cargo build -p vaultix-api`)
- **Python 3.10+** with `pip install -r dashboard/requirements.txt`

### Launch

```powershell
streamlit run dashboard/app.py
```

Then select **Demo Control Center** in the left Streamlit sidebar.

1. Click **1. Setup Nodes** (creates `demo_nodes/node1..3` with isolated ports `8081–8083`, SQLite DBs, and Ed25519 keys).
2. Click **2. Build Binary** (compiles `vaultix-api`).
3. Click **3. Start All** (starts the local Replay Mock RPC on port `8899` if in Replay mode, plus all 3 Vaultix nodes).
4. Click **Run Full Demo Automatically (Steps 1-7)** or step through buttons 1–7 one by one.

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Binary not found` on Start All | Rust binary hasn't been compiled yet | Click **2. Build Binary** first |
| Port `8081–8083` already in use | Leftover `vaultix-api.exe` process from an earlier run | Click **Stop All** (or run `taskkill /F /IM vaultix-api.exe` in PowerShell) |
| **DUPLICATE NODE ID DETECTED** | Two nodes share the same `keys/vaultix-node.key` | Click **Reset Demo** with *Keep Ed25519 keys* **unchecked**, then **1. Setup Nodes** |
| Devnet airdrop fails (`HTTP 429`) | Public Solana devnet faucet rate limit | Switch to **Replay (offline fixtures)** mode, or fund the displayed address at `https://faucet.solana.com` |
| Peer count is `0` or confirmations don't sync | `VAULTIX_PEERS` wasn't wired | Click **Stop All**, then **1. Setup Nodes**, then **3. Start All** |
