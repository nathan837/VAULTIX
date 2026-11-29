"""Local mock Solana JSON-RPC server for offline Replay mode and fixture recording.

Implements the exact 4 JSON-RPC methods called by `vaultix-blockchain/src/rpc.rs`:
  1. getTransaction
  2. getSignaturesForAddress
  3. getAccountInfo
  4. simulateTransaction

Can be run as a standalone background process (`python -m demo_control.mock_rpc`)
and managed via PID file so it stays alive across Streamlit reruns.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DEFAULT_MOCK_PORT = 8899
MOCK_PID_FILE = FIXTURES_DIR.parent / "mock_rpc.pid"
MOCK_LOG_FILE = FIXTURES_DIR.parent / "mock_rpc.log"


def load_demo_data(fixtures_dir: Path = FIXTURES_DIR) -> Dict[str, Any]:
    """Loads demo_data.json containing the active signatures and addresses."""
    path = fixtures_dir / "demo_data.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _load_tx_map(fixtures_dir: Path = FIXTURES_DIR) -> Dict[str, Dict[str, Any]]:
    """Loads recorded transaction fixtures keyed by their transaction signature."""
    tx_map: Dict[str, Dict[str, Any]] = {}
    for fname in ("clean_tx.json", "delegate_tx.json", "drain_tx.json"):
        fpath = fixtures_dir / fname
        if not fpath.exists():
            continue
        data = json.loads(fpath.read_text(encoding="utf-8"))
        sigs = data.get("transaction", {}).get("signatures", [])
        if sigs:
            tx_map[sigs[0]] = data
    return tx_map


def _build_signatures_for_address(
    address: str, tx_map: Dict[str, Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Builds getSignaturesForAddress entries for any recorded tx referencing `address`."""
    entries: List[Dict[str, Any]] = []
    for sig, tx in tx_map.items():
        keys = tx.get("transaction", {}).get("message", {}).get("accountKeys", [])
        pubkeys = [k.get("pubkey") if isinstance(k, dict) else k for k in keys]
        if address in pubkeys:
            entries.append(
                {
                    "signature": sig,
                    "slot": tx.get("slot", 310000100),
                    "err": tx.get("meta", {}).get("err"),
                    "blockTime": tx.get("blockTime"),
                    "confirmationStatus": "confirmed",
                }
            )
    return entries


class _MockRpcHandler(BaseHTTPRequestHandler):
    """HTTP handler serving Solana JSON-RPC 2.0 requests from local fixtures."""

    def log_message(self, format: str, *args: Any) -> None:
        # Write concise logs to stdout (captured in mock_rpc.log).
        sys.stdout.write(f"[mock-rpc] {format % args}\n")
        sys.stdout.flush()

    def do_GET(self) -> None:
        """Simple health check endpoint for the mock RPC server."""
        if self.path == "/health":
            body = json.dumps({"status": "ok", "mode": "replay"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        """Handles Solana JSON-RPC POST requests."""
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            req = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            self._send_json(400, {"error": f"Invalid JSON: {exc}"})
            return

        req_id = req.get("id", 1)
        method = req.get("method", "")
        params = req.get("params", [])

        tx_map = _load_tx_map(FIXTURES_DIR)

        if method == "getTransaction":
            sig = params[0] if params else ""
            result = tx_map.get(sig)
            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": result})
            return

        if method == "getSignaturesForAddress":
            addr = params[0] if params else ""
            opts = params[1] if len(params) > 1 and isinstance(params[1], dict) else {}
            limit = int(opts.get("limit", 10))
            entries = _build_signatures_for_address(addr, tx_map)[:limit]
            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": entries})
            return

        if method == "getAccountInfo":
            # Return a minimal valid parsed account value so wallet assessment succeeds offline.
            value = {
                "lamports": 900000000,
                "owner": "11111111111111111111111111111111",
                "executable": False,
                "rentEpoch": 0,
                "data": ["", "base64"],
            }
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"context": {"slot": 310000105}, "value": value},
                },
            )
            return

        if method == "simulateTransaction":
            value = {
                "err": None,
                "logs": [
                    "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]",
                    "Program log: Instruction: Approve",
                    "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success",
                ],
                "unitsConsumed": 2840,
            }
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"context": {"slot": 310000105}, "value": value},
                },
            )
            return

        self._send_json(
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
        )

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve_forever(host: str = "127.0.0.1", port: int = DEFAULT_MOCK_PORT) -> None:
    """Runs the blocking mock JSON-RPC HTTP server."""
    server = ThreadingHTTPServer((host, port), _MockRpcHandler)
    print(f"[mock-rpc] Listening on http://{host}:{port}", flush=True)
    server.serve_forever()


def is_mock_rpc_running(port: int = DEFAULT_MOCK_PORT) -> bool:
    """Checks whether the local mock RPC server responds on /health."""
    try:
        resp = requests.get(f"http://127.0.0.1:{port}/health", timeout=1.0)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def start_mock_rpc(port: int = DEFAULT_MOCK_PORT) -> Tuple[bool, str]:
    """Starts the mock Solana JSON-RPC server in a detached background process."""
    if is_mock_rpc_running(port):
        return True, f"Mock Solana RPC already running on http://127.0.0.1:{port}"

    dashboard_dir = Path(__file__).resolve().parents[1]
    log_handle = open(MOCK_LOG_FILE, "a", encoding="utf-8")

    creationflags = 0
    start_new_session = False
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    else:
        start_new_session = True

    proc = subprocess.Popen(
        [sys.executable, "-m", "demo_control.mock_rpc", str(port)],
        cwd=str(dashboard_dir),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        creationflags=creationflags,
        start_new_session=start_new_session,
    )
    log_handle.close()
    MOCK_PID_FILE.write_text(str(proc.pid), encoding="utf-8")

    deadline = time.time() + 4.0
    while time.time() < deadline:
        if is_mock_rpc_running(port):
            return True, f"Mock Solana RPC started on http://127.0.0.1:{port} (PID {proc.pid})."
        time.sleep(0.2)

    return False, "Mock Solana RPC failed to start. Check dashboard/demo_control/mock_rpc.log."


def stop_mock_rpc() -> Tuple[bool, str]:
    """Stops the background mock Solana JSON-RPC server."""
    if not MOCK_PID_FILE.exists():
        return True, "Mock Solana RPC is not running."
    try:
        pid = int(MOCK_PID_FILE.read_text(encoding="utf-8").strip())
    except ValueError:
        MOCK_PID_FILE.unlink(missing_ok=True)
        return True, "Removed invalid mock_rpc.pid."

    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    MOCK_PID_FILE.unlink(missing_ok=True)
    return True, f"Mock Solana RPC (PID {pid}) stopped."


def record_fixtures(
    clean_sig: str,
    delegate_sig: str,
    drain_sig: str,
    rpc_url: str = "https://api.devnet.solana.com",
    fixtures_dir: Path = FIXTURES_DIR,
) -> Tuple[bool, str]:
    """Fetches real devnet transactions with jsonParsed encoding and saves them as replay fixtures."""
    mapping = {
        "clean_tx.json": clean_sig.strip(),
        "delegate_tx.json": delegate_sig.strip(),
        "drain_tx.json": drain_sig.strip(),
    }
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    for filename, sig in mapping.items():
        if not sig:
            return False, f"Missing signature for {filename}."

        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getTransaction",
            "params": [
                sig,
                {
                    "encoding": "jsonParsed",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 0,
                },
            ],
        }
        try:
            resp = requests.post(rpc_url, json=payload, timeout=15.0)
        except requests.RequestException as exc:
            return False, f"RPC request failed for {filename}: {exc}"

        if resp.status_code != 200:
            return False, f"RPC returned HTTP {resp.status_code} for {filename}."

        data = resp.json()
        if data.get("error"):
            return False, f"RPC error for {filename}: {data['error']}"
        result = data.get("result")
        if result is None:
            return False, f"Transaction {sig} not found/confirmed on {rpc_url}."

        (fixtures_dir / filename).write_text(json.dumps(result, indent=2), encoding="utf-8")

    return True, "Saved clean_tx.json, delegate_tx.json, and drain_tx.json to fixtures/."


if __name__ == "__main__":
    listen_port = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_MOCK_PORT
    serve_forever(port=listen_port)
