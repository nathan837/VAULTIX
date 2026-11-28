//! SPL Token authority and delegation instruction parsing.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transfers::{SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID};
use crate::types::{AccountInfo, DecodedInstruction, DecodedTransaction};

/// Extracted SPL Token `setAuthority` instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityChange {
    /// Target token account or mint whose authority was modified.
    pub account: String,
    /// Authority type (e.g., `"accountOwner"`, `"mintTokens"`, `"freezeAccount"`, `"closeAccount"`).
    pub authority_type: String,
    /// Current authority that signed the change.
    pub current_authority: String,
    /// Newly assigned authority, or `None` if authority was revoked/renounced.
    pub new_authority: Option<String>,
    /// Whether this instruction occurred inside a cross-program invocation.
    pub is_inner: bool,
}

/// Extracted SPL Token `approve` or `approveChecked` delegation instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenDelegation {
    /// Token account on which spending authority was delegated.
    pub source: String,
    /// Delegate address granted spending permission.
    pub delegate: String,
    /// Owner/authority of the token account.
    pub owner: String,
    /// Token mint address, when available (`approveChecked`).
    pub mint: Option<String>,
    /// Delegated allowance in base units.
    pub amount: u64,
    /// Whether this instruction occurred inside a cross-program invocation.
    pub is_inner: bool,
}

/// Extracts all parsed SPL Token `setAuthority` instructions from top-level and inner instructions.
pub fn extract_authority_changes(tx: &DecodedTransaction) -> Vec<AuthorityChange> {
    let mut changes = Vec::new();
    for ix in &tx.instructions {
        if let Some(change) = parse_authority_change(ix, false) {
            changes.push(change);
        }
    }
    for group in &tx.inner_instructions {
        for ix in &group.instructions {
            if let Some(change) = parse_authority_change(ix, true) {
                changes.push(change);
            }
        }
    }
    changes
}

/// Extracts all parsed SPL Token `approve` and `approveChecked` instructions.
pub fn extract_token_delegations(tx: &DecodedTransaction) -> Vec<TokenDelegation> {
    let mut delegations = Vec::new();
    for ix in &tx.instructions {
        if let Some(del) = parse_delegation(ix, false) {
            delegations.push(del);
        }
    }
    for group in &tx.inner_instructions {
        for ix in &group.instructions {
            if let Some(del) = parse_delegation(ix, true) {
                delegations.push(del);
            }
        }
    }
    delegations
}

/// Attempts to parse a single `jsonParsed` SPL Token or Token-2022 `setAuthority` instruction.
fn parse_authority_change(ix: &DecodedInstruction, is_inner: bool) -> Option<AuthorityChange> {
    if ix.program_id != SPL_TOKEN_PROGRAM_ID
        && ix.program_id != TOKEN_2022_PROGRAM_ID
        && ix.program.as_deref() != Some("spl-token")
        && ix.program.as_deref() != Some("spl-token-2022")
    {
        return None;
    }
    let parsed = ix.parsed.as_ref()?;
    if parsed.get("type")?.as_str()? != "setAuthority" {
        return None;
    }

    let info = parsed.get("info")?;
    let account = get_str(info, "account").or_else(|| get_str(info, "mint"))?;
    let authority_type = get_str(info, "authorityType")?;
    let current_authority = get_str(info, "authority")?;
    let new_authority = get_str(info, "newAuthority");

    Some(AuthorityChange {
        account,
        authority_type,
        current_authority,
        new_authority,
        is_inner,
    })
}

/// Attempts to parse a single `jsonParsed` SPL Token or Token-2022 `approve` / `approveChecked` instruction.
fn parse_delegation(ix: &DecodedInstruction, is_inner: bool) -> Option<TokenDelegation> {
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
        "approve" => {
            let source = get_str(info, "source")?;
            let delegate = get_str(info, "delegate")?;
            let owner = get_str(info, "owner")?;
            let amount = info.get("amount")?.as_str()?.parse::<u64>().ok()?;
            Some(TokenDelegation {
                source,
                delegate,
                owner,
                mint: None,
                amount,
                is_inner,
            })
        }
        "approveChecked" => {
            let source = get_str(info, "source")?;
            let delegate = get_str(info, "delegate")?;
            let owner = get_str(info, "owner")?;
            let mint = get_str(info, "mint");
            let amount = info
                .get("tokenAmount")?
                .get("amount")?
                .as_str()?
                .parse::<u64>()
                .ok()?;
            Some(TokenDelegation {
                source,
                delegate,
                owner,
                mint,
                amount,
                is_inner,
            })
        }
        _ => None,
    }
}

/// Reads a non-null string field from a JSON object.
fn get_str(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)?.as_str().map(ToString::to_string)
}

/// Parsed mint and freeze authority configuration from a `jsonParsed` SPL Token mint account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintAuthorityInfo {
    /// Active mint authority, or `None` if fixed supply.
    pub mint_authority: Option<String>,
    /// Active freeze authority, or `None` if freezing is disabled.
    pub freeze_authority: Option<String>,
    /// Token decimals reported on the mint.
    pub decimals: Option<u8>,
    /// Whether the mint account is initialized.
    pub is_initialized: bool,
}

/// Parsed upgrade authority configuration from a `jsonParsed` BPF Upgradeable Loader account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramUpgradeInfo {
    /// Associated programdata account address (when inspecting a `"program"` account).
    pub programdata_address: Option<String>,
    /// Active upgrade authority, or `None` if the program is immutable.
    pub upgrade_authority: Option<String>,
}

/// Extracts [`MintAuthorityInfo`] from a `jsonParsed` [`AccountInfo`] if it represents an SPL mint.
pub fn parse_mint_authority_info(account: &AccountInfo) -> Option<MintAuthorityInfo> {
    let parsed = account.data.get("parsed")?;
    if parsed.get("type")?.as_str()? != "mint" {
        return None;
    }
    let info = parsed.get("info")?;
    Some(MintAuthorityInfo {
        mint_authority: get_str(info, "mintAuthority"),
        freeze_authority: get_str(info, "freezeAuthority"),
        decimals: info
            .get("decimals")
            .and_then(|d| d.as_u64())
            .and_then(|d| u8::try_from(d).ok()),
        is_initialized: info
            .get("isInitialized")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })
}

/// Extracts [`ProgramUpgradeInfo`] from a `jsonParsed` [`AccountInfo`] for a BPF Upgradeable program/programData.
pub fn parse_program_upgrade_info(account: &AccountInfo) -> Option<ProgramUpgradeInfo> {
    let parsed = account.data.get("parsed")?;
    let ty = parsed.get("type")?.as_str()?;
    let info = parsed.get("info")?;

    match ty {
        "program" => Some(ProgramUpgradeInfo {
            programdata_address: get_str(info, "programData"),
            upgrade_authority: None,
        }),
        "programData" => Some(ProgramUpgradeInfo {
            programdata_address: None,
            upgrade_authority: get_str(info, "authority"),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vaultix_core::TransactionData;

    use super::{extract_authority_changes, extract_token_delegations};
    use crate::transfers::SPL_TOKEN_PROGRAM_ID;
    use crate::types::{DecodedInstruction, DecodedTransaction};

    // Verifies parsing of SPL Token setAuthority and approveChecked instructions.
    #[test]
    fn parses_set_authority_and_approve_checked() {
        let tx = DecodedTransaction {
            transaction: TransactionData {
                signature: "sig-auth".to_string(),
                slot: 42,
                success: true,
                account_addresses: vec![],
                program_ids: vec![],
                timestamp: None,
            },
            instructions: vec![
                DecodedInstruction {
                    program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                    program: Some("spl-token".to_string()),
                    parsed: Some(json!({
                        "type": "setAuthority",
                        "info": {
                            "account": "VictimTokenAccount",
                            "authorityType": "accountOwner",
                            "authority": "VictimWallet",
                            "newAuthority": "AttackerWallet"
                        }
                    })),
                    raw_data: None,
                    accounts: vec![],
                },
                DecodedInstruction {
                    program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                    program: Some("spl-token".to_string()),
                    parsed: Some(json!({
                        "type": "approveChecked",
                        "info": {
                            "source": "VictimTokenAccount",
                            "delegate": "DrainerDelegate",
                            "owner": "VictimWallet",
                            "mint": "UsdcMint",
                            "tokenAmount": { "amount": "18446744073709551615", "decimals": 6 }
                        }
                    })),
                    raw_data: None,
                    accounts: vec![],
                },
            ],
            inner_instructions: vec![],
            log_messages: vec![],
            fee_lamports: Some(5000),
            version: None,
            pre_balances: vec![],
            post_balances: vec![],
            pre_token_balances: vec![],
            post_token_balances: vec![],
        };

        let changes = extract_authority_changes(&tx);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].authority_type, "accountOwner");
        assert_eq!(changes[0].new_authority.as_deref(), Some("AttackerWallet"));

        let delegations = extract_token_delegations(&tx);
        assert_eq!(delegations.len(), 1);
        assert_eq!(delegations[0].delegate, "DrainerDelegate");
        assert_eq!(delegations[0].amount, u64::MAX);
    }

    // Verifies parsing of mint/freeze authority and BPF upgradeable programData accounts.
    #[test]
    fn parses_mint_and_program_upgrade_authorities() {
        let mint_acct = crate::types::AccountInfo {
            lamports: 1_461_600,
            owner: SPL_TOKEN_PROGRAM_ID.to_string(),
            executable: false,
            data: json!({
                "parsed": {
                    "type": "mint",
                    "info": {
                        "mintAuthority": "MintAuth111",
                        "freezeAuthority": "FreezeAuth111",
                        "decimals": 6,
                        "isInitialized": true
                    }
                }
            }),
        };
        let mint = super::parse_mint_authority_info(&mint_acct).expect("mint should parse");
        assert_eq!(mint.mint_authority.as_deref(), Some("MintAuth111"));
        assert_eq!(mint.freeze_authority.as_deref(), Some("FreezeAuth111"));
        assert_eq!(mint.decimals, Some(6));
        assert!(mint.is_initialized);

        let prog_data = crate::types::AccountInfo {
            lamports: 10_000_000,
            owner: "BPFLoaderUpgradeab1e11111111111111111111111".to_string(),
            executable: false,
            data: json!({
                "parsed": {
                    "type": "programData",
                    "info": {
                        "authority": "UpgradeAuth111"
                    }
                }
            }),
        };
        let prog = super::parse_program_upgrade_info(&prog_data).expect("programData should parse");
        assert_eq!(prog.upgrade_authority.as_deref(), Some("UpgradeAuth111"));
    }
}
