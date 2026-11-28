//! SOL and SPL Token transfer extraction from decoded Solana transactions.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{DecodedInstruction, DecodedTransaction};

/// Canonical Solana System Program ID.
pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";

/// Canonical original SPL Token Program ID.
pub const SPL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

/// Canonical SPL Token-2022 (Token Extensions) Program ID.
pub const TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

/// Extracted native SOL transfer instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolTransfer {
    /// Source wallet address.
    pub source: String,
    /// Destination wallet address.
    pub destination: String,
    /// Amount transferred in lamports.
    pub lamports: u64,
    /// Whether this transfer occurred inside a cross-program invocation.
    pub is_inner: bool,
}

/// Extracted SPL Token transfer or `transferChecked` instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplTokenTransfer {
    /// Source token account address.
    pub source: String,
    /// Destination token account address.
    pub destination: String,
    /// Authority/owner signing the transfer.
    pub authority: String,
    /// Token mint address, when available (`transferChecked`).
    pub mint: Option<String>,
    /// Raw token amount in base units.
    pub amount: u64,
    /// Token decimals, when available (`transferChecked`).
    pub decimals: Option<u8>,
    /// Whether this transfer occurred inside a cross-program invocation.
    pub is_inner: bool,
}

/// Extracts all parsed native SOL transfers from top-level and inner instructions.
pub fn extract_sol_transfers(tx: &DecodedTransaction) -> Vec<SolTransfer> {
    let mut transfers = Vec::new();
    for ix in &tx.instructions {
        if let Some(transfer) = parse_sol_transfer(ix, false) {
            transfers.push(transfer);
        }
    }
    for group in &tx.inner_instructions {
        for ix in &group.instructions {
            if let Some(transfer) = parse_sol_transfer(ix, true) {
                transfers.push(transfer);
            }
        }
    }
    transfers
}

/// Extracts all parsed SPL Token transfers (`transfer` and `transferChecked`) from top-level and inner instructions.
pub fn extract_spl_transfers(tx: &DecodedTransaction) -> Vec<SplTokenTransfer> {
    let mut transfers = Vec::new();
    for ix in &tx.instructions {
        if let Some(transfer) = parse_spl_transfer(ix, false) {
            transfers.push(transfer);
        }
    }
    for group in &tx.inner_instructions {
        for ix in &group.instructions {
            if let Some(transfer) = parse_spl_transfer(ix, true) {
                transfers.push(transfer);
            }
        }
    }
    transfers
}

/// Attempts to parse a single `jsonParsed` System Program SOL transfer instruction.
fn parse_sol_transfer(ix: &DecodedInstruction, is_inner: bool) -> Option<SolTransfer> {
    if ix.program_id != SYSTEM_PROGRAM_ID && ix.program.as_deref() != Some("system") {
        return None;
    }
    let parsed = ix.parsed.as_ref()?;
    let ix_type = parsed.get("type")?.as_str()?;
    if ix_type != "transfer" && ix_type != "transferWithSeed" {
        return None;
    }

    let info = parsed.get("info")?;
    let source = get_str(info, "source")?;
    let destination = get_str(info, "destination")?;
    let lamports = info.get("lamports")?.as_u64()?;

    Some(SolTransfer {
        source,
        destination,
        lamports,
        is_inner,
    })
}

/// Attempts to parse a single `jsonParsed` SPL Token or Token-2022 `transfer` / `transferChecked` instruction.
fn parse_spl_transfer(ix: &DecodedInstruction, is_inner: bool) -> Option<SplTokenTransfer> {
    if ix.program_id != SPL_TOKEN_PROGRAM_ID
        && ix.program_id != TOKEN_2022_PROGRAM_ID
        && ix.program.as_deref() != Some("spl-token")
        && ix.program.as_deref() != Some("spl-token-2022")
    {
        return None;
    }
    let parsed = ix.parsed.as_ref()?;
    let ix_type = parsed.get("type")?.as_str()?;
    let info = parsed.get("info")?;

    match ix_type {
        "transfer" => {
            let source = get_str(info, "source")?;
            let destination = get_str(info, "destination")?;
            let authority = get_str(info, "authority")?;
            let amount = info.get("amount")?.as_str()?.parse::<u64>().ok()?;
            Some(SplTokenTransfer {
                source,
                destination,
                authority,
                mint: None,
                amount,
                decimals: None,
                is_inner,
            })
        }
        "transferChecked" => {
            let source = get_str(info, "source")?;
            let destination = get_str(info, "destination")?;
            let authority = get_str(info, "authority")?;
            let mint = get_str(info, "mint");
            let token_amount = info.get("tokenAmount")?;
            let amount = token_amount.get("amount")?.as_str()?.parse::<u64>().ok()?;
            let decimals = token_amount
                .get("decimals")
                .and_then(|d| d.as_u64())
                .and_then(|d| u8::try_from(d).ok());

            Some(SplTokenTransfer {
                source,
                destination,
                authority,
                mint,
                amount,
                decimals,
                is_inner,
            })
        }
        _ => None,
    }
}

/// Reads a string field from a JSON object.
fn get_str(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)?.as_str().map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vaultix_core::TransactionData;

    use super::{extract_sol_transfers, extract_spl_transfers, SPL_TOKEN_PROGRAM_ID};
    use crate::transfers::SYSTEM_PROGRAM_ID;
    use crate::types::{DecodedInstruction, DecodedTransaction, InnerInstructionGroup};

    // Verifies extraction of top-level SOL transfers and inner SPL Token transferChecked instructions.
    #[test]
    fn extracts_sol_and_spl_transfers_including_inner() {
        let tx = DecodedTransaction {
            transaction: TransactionData {
                signature: "sig-1".to_string(),
                slot: 100,
                success: true,
                account_addresses: vec![],
                program_ids: vec![],
                timestamp: Some(1_700_000_000),
            },
            instructions: vec![DecodedInstruction {
                program_id: SYSTEM_PROGRAM_ID.to_string(),
                program: Some("system".to_string()),
                parsed: Some(json!({
                    "type": "transfer",
                    "info": {
                        "source": "Alice",
                        "destination": "Bob",
                        "lamports": 500_000
                    }
                })),
                raw_data: None,
                accounts: vec![],
            }],
            inner_instructions: vec![InnerInstructionGroup {
                index: 0,
                instructions: vec![DecodedInstruction {
                    program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                    program: Some("spl-token".to_string()),
                    parsed: Some(json!({
                        "type": "transferChecked",
                        "info": {
                            "source": "AliceAta",
                            "destination": "BobAta",
                            "authority": "Alice",
                            "mint": "Mint111",
                            "tokenAmount": { "amount": "2500000", "decimals": 6 }
                        }
                    })),
                    raw_data: None,
                    accounts: vec![],
                }],
            }],
            log_messages: vec![],
            fee_lamports: Some(5000),
            version: None,
            pre_balances: vec![],
            post_balances: vec![],
            pre_token_balances: vec![],
            post_token_balances: vec![],
        };

        let sol = extract_sol_transfers(&tx);
        assert_eq!(sol.len(), 1);
        assert_eq!(sol[0].lamports, 500_000);
        assert!(!sol[0].is_inner);

        let spl = extract_spl_transfers(&tx);
        assert_eq!(spl.len(), 1);
        assert_eq!(spl[0].amount, 2_500_000);
        assert_eq!(spl[0].mint.as_deref(), Some("Mint111"));
        assert_eq!(spl[0].decimals, Some(6));
        assert!(spl[0].is_inner);
    }
}
