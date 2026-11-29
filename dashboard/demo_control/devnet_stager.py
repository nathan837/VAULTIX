"""Solana Devnet scam staging helper using `solders` and `solana-py`.

Generates local keypairs (victim, attacker, clean), funds them via devnet
airdrop (with rate-limit retry and faucet.solana.com fallback instructions),
and executes:
  1. Clean SOL transfer (victim -> clean)
  2. SPL Token mint + mint 1,000 tokens to victim + max-u64 delegate approval to attacker
  3. Delegate token drain transfer (attacker transfers victim's tokens out)

Saves all addresses and signatures to `demo-data.json` in the repo root.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from .process_manager import REPO_ROOT

DEVNET_RPC_URL = "https://api.devnet.solana.com"
STAGING_KEYS_DIR = REPO_ROOT / "demo_nodes" / "staging_keys"
DEMO_DATA_PATH = REPO_ROOT / "demo-data.json"
MAX_U64 = (1 << 64) - 1


def _load_or_create_keypair(path: Path) -> Any:
    """Loads a Solana Keypair JSON array from `path`, or generates and saves a new one."""
    from solders.keypair import Keypair  # type: ignore

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        return Keypair.from_bytes(bytes(raw))
    kp = Keypair()
    path.write_text(json.dumps(list(bytes(kp))), encoding="utf-8")
    return kp


def _airdrop_with_retry(
    client: Any,
    pubkey: Any,
    lamports: int,
    label: str,
    on_status: Optional[Callable[[str], None]] = None,
    retries: int = 3,
) -> Tuple[bool, str]:
    """Requests a devnet SOL airdrop with retry/backoff for HTTP 429 rate limits."""
    for attempt in range(1, retries + 1):
        try:
            if on_status:
                on_status(f"Requesting devnet airdrop for {label} (attempt {attempt}/{retries})...")
            resp = client.request_airdrop(pubkey, lamports)
            sig = resp.value
            client.confirm_transaction(sig, commitment="confirmed")
            return True, str(sig)
        except Exception as exc:
            err_str = str(exc)
            if attempt < retries:
                wait_secs = attempt * 3
                if on_status:
                    on_status(f"Airdrop attempt {attempt} failed ({err_str}); retrying in {wait_secs}s...")
                time.sleep(wait_secs)
            else:
                return False, (
                    f"Devnet airdrop failed for {label} ({pubkey}): {err_str}. "
                    f"Please fund this address manually at https://faucet.solana.com and retry."
                )
    return False, "Airdrop failed."


def stage_devnet_demo(
    rpc_url: str = DEVNET_RPC_URL,
    on_status: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, Dict[str, Any], str]:
    """Runs the full devnet staging sequence and writes `demo-data.json`.

    Returns `(success, demo_data_dict, message)`.
    """
    try:
        from solana.rpc.api import Client  # type: ignore
        from solana.transaction import Transaction  # type: ignore
        from solders.system_program import TransferParams, transfer  # type: ignore
        from spl.token.client import Token  # type: ignore
        from spl.token.constants import TOKEN_PROGRAM_ID  # type: ignore
        from spl.token.instructions import (  # type: ignore
            ApproveParams,
            TransferParams as SplTransferParams,
            approve,
            transfer as spl_transfer,
        )
    except ImportError as exc:
        return (
            False,
            {},
            f"Missing Python Solana dependencies ({exc}). Run: pip install -r dashboard/requirements.txt",
        )

    client = Client(rpc_url)

    victim = _load_or_create_keypair(STAGING_KEYS_DIR / "victim.json")
    attacker = _load_or_create_keypair(STAGING_KEYS_DIR / "attacker.json")
    clean = _load_or_create_keypair(STAGING_KEYS_DIR / "clean.json")

    # 1. Ensure victim and attacker have enough devnet SOL for fees and rent.
    for kp, label, min_lamports in [
        (victim, "victim", 500_000_000),
        (attacker, "attacker", 200_000_000),
    ]:
        bal = client.get_balance(kp.pubkey()).value
        if bal < min_lamports:
            ok, msg = _airdrop_with_retry(client, kp.pubkey(), 1_000_000_000, label, on_status)
            if not ok:
                return False, {"victim_address": str(victim.pubkey()), "attacker_address": str(attacker.pubkey())}, msg

    # 2. Normal SOL transfer: victim -> clean (0.05 SOL).
    if on_status:
        on_status("Sending clean SOL transfer (victim -> clean)...")
    blockhash = client.get_latest_blockhash().value.blockhash
    clean_tx = Transaction(recent_blockhash=blockhash, fee_payer=victim.pubkey())
    clean_tx.add(
        transfer(
            TransferParams(
                from_pubkey=victim.pubkey(),
                to_pubkey=clean.pubkey(),
                lamports=50_000_000,
            )
        )
    )
    clean_sig = str(client.send_transaction(clean_tx, victim).value)
    client.confirm_transaction(clean_sig, commitment="confirmed")

    # 3. Create SPL token mint and mint 1,000 tokens (decimals=6) to victim.
    if on_status:
        on_status("Creating SPL token mint and minting 1,000 tokens to victim...")
    token = Token.create_mint(
        conn=client,
        payer=victim,
        mint_authority=victim.pubkey(),
        decimals=6,
        program_id=TOKEN_PROGRAM_ID,
    )
    victim_ata = token.create_associated_token_account(victim.pubkey())
    attacker_ata = token.create_associated_token_account(attacker.pubkey())
    token.mint_to(
        dest=victim_ata,
        mint_authority=victim,
        amount=1_000_000_000,  # 1,000 tokens with 6 decimals
    )

    # 4. Victim approves attacker as delegate with maximum u64 allowance.
    if on_status:
        on_status("Sending scam delegation approval (victim approves attacker for u64::MAX)...")
    blockhash = client.get_latest_blockhash().value.blockhash
    approve_tx = Transaction(recent_blockhash=blockhash, fee_payer=victim.pubkey())
    approve_tx.add(
        approve(
            ApproveParams(
                program_id=TOKEN_PROGRAM_ID,
                source=victim_ata,
                delegate=attacker.pubkey(),
                owner=victim.pubkey(),
                amount=MAX_U64,
            )
        )
    )
    delegate_sig = str(client.send_transaction(approve_tx, victim).value)
    client.confirm_transaction(delegate_sig, commitment="confirmed")

    # 5. Attacker drains the 1,000 tokens using the delegated authority.
    if on_status:
        on_status("Sending delegate drain transfer (attacker -> attacker ATA)...")
    blockhash = client.get_latest_blockhash().value.blockhash
    drain_tx = Transaction(recent_blockhash=blockhash, fee_payer=attacker.pubkey())
    drain_tx.add(
        spl_transfer(
            SplTransferParams(
                program_id=TOKEN_PROGRAM_ID,
                source=victim_ata,
                dest=attacker_ata,
                owner=attacker.pubkey(),
                amount=1_000_000_000,
            )
        )
    )
    drain_sig = str(client.send_transaction(drain_tx, attacker).value)
    client.confirm_transaction(drain_sig, commitment="confirmed")

    demo_data = {
        "mode": "devnet",
        "victim_address": str(victim.pubkey()),
        "attacker_address": str(attacker.pubkey()),
        "clean_address": str(clean.pubkey()),
        "mint_address": str(token.pubkey),
        "victim_token_account": str(victim_ata),
        "attacker_token_account": str(attacker_ata),
        "clean_tx_signature": clean_sig,
        "delegate_tx_signature": delegate_sig,
        "drain_tx_signature": drain_sig,
    }
    DEMO_DATA_PATH.write_text(json.dumps(demo_data, indent=2), encoding="utf-8")

    return True, demo_data, "Staged clean transfer, max-u64 delegation, and drain on Solana devnet!"
