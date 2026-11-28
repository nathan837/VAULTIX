//! Deterministic, rule-based fraud detection rules (Priorities 1–3).

use std::collections::HashMap;

use serde_json::json;
use vaultix_blockchain::{
    AuthorityChange, DecodedTransaction, SignatureInfo, SolTransfer, SplTokenTransfer,
    TokenDelegation,
};
use vaultix_core::{DetectionResult, ThreatEvidence};

use crate::analysis::ThreatIntelList;

/// Threshold above which a raw token delegation amount is treated as suspiciously large
/// when paired with an untrusted or unknown delegate (`10^12` base units).
const LARGE_DELEGATION_THRESHOLD: u64 = 1_000_000_000_000;

/// Runs Priority 1 rules: interactions with known malicious addresses and programs.
pub fn detect_known_malicious(
    decoded: &DecodedTransaction,
    sol_transfers: &[SolTransfer],
    spl_transfers: &[SplTokenTransfer],
    intel: &ThreatIntelList,
    now: i64,
) -> Vec<DetectionResult> {
    let mut detections = Vec::new();
    let sig = &decoded.transaction.signature;

    // Check invoked program IDs against known malicious programs.
    for program_id in &decoded.transaction.program_ids {
        if let Some(entry) = intel.get_program(program_id) {
            detections.push(DetectionResult {
                detection_id: format!("p1-prog-{sig}-{program_id}"),
                threat_category: "known_malicious_program".to_string(),
                severity: 90,
                confidence: 0.90,
                description: format!(
                    "Transaction invokes flagged program {} ({})",
                    program_id, entry.label
                ),
                evidence: vec![ThreatEvidence {
                    evidence_type: "known_malicious_program".to_string(),
                    description: format!("Program {} matched threat list", program_id),
                    subject: program_id.clone(),
                    supporting_data: Some(json!({
                        "transaction": sig,
                        "label": entry.label,
                    })),
                    observed_at: now,
                    source: entry.source.clone(),
                }],
                subject: sig.clone(),
                detected_at: now,
            });
        }
    }

    // Check involved account addresses against known malicious addresses.
    for addr in &decoded.transaction.account_addresses {
        if let Some(entry) = intel.get_address(addr) {
            let received_from = sol_transfers.iter().any(|t| t.source == *addr)
                || spl_transfers.iter().any(|t| t.source == *addr);
            let sent_to = sol_transfers.iter().any(|t| t.destination == *addr)
                || spl_transfers.iter().any(|t| t.destination == *addr);

            let interaction_note = match (received_from, sent_to) {
                (true, true) => "bidirectional transfer with flagged address",
                (true, false) => "received funds from flagged address",
                (false, true) => "sent funds to flagged address",
                (false, false) => "account interaction with flagged address",
            };

            detections.push(DetectionResult {
                detection_id: format!("p1-addr-{sig}-{addr}"),
                threat_category: "known_malicious_address".to_string(),
                severity: if sent_to { 85 } else { 75 },
                confidence: 0.88,
                description: format!("{interaction_note}: {addr} ({})", entry.label),
                evidence: vec![ThreatEvidence {
                    evidence_type: "known_malicious_address".to_string(),
                    description: format!("{interaction_note}: {addr}"),
                    subject: addr.clone(),
                    supporting_data: Some(json!({
                        "transaction": sig,
                        "label": entry.label,
                        "received_from": received_from,
                        "sent_to": sent_to,
                    })),
                    observed_at: now,
                    source: entry.source.clone(),
                }],
                subject: sig.clone(),
                detected_at: now,
            });
        }
    }

    detections
}

/// Runs Priority 2 rules: contextual analysis of SPL Token authority changes and delegations.
///
/// Authority revocations (`new_authority: None`) are treated as benign and not flagged.
pub fn detect_authority_and_delegation(
    decoded: &DecodedTransaction,
    authority_changes: &[AuthorityChange],
    delegations: &[TokenDelegation],
    intel: &ThreatIntelList,
    now: i64,
) -> Vec<DetectionResult> {
    let mut detections = Vec::new();
    let sig = &decoded.transaction.signature;

    for (idx, change) in authority_changes.iter().enumerate() {
        let Some(new_auth) = &change.new_authority else {
            // Revoking/renouncing authority is not suspicious by itself.
            continue;
        };

        let flagged_target = intel.get_address(new_auth);
        let is_high_impact = matches!(
            change.authority_type.as_str(),
            "accountOwner" | "closeAccount" | "mintTokens" | "freezeAccount"
        );

        if flagged_target.is_some() || is_high_impact {
            let (severity, confidence, reason) = if let Some(entry) = flagged_target {
                (
                    90,
                    0.90,
                    format!(
                        "Token {} authority on {} transferred to flagged address {} ({})",
                        change.authority_type, change.account, new_auth, entry.label
                    ),
                )
            } else {
                (
                    55,
                    0.65,
                    format!(
                        "Token {} authority on {} reassigned from {} to {}",
                        change.authority_type, change.account, change.current_authority, new_auth
                    ),
                )
            };

            detections.push(DetectionResult {
                detection_id: format!("p2-auth-{sig}-{idx}"),
                threat_category: "suspicious_authority_change".to_string(),
                severity,
                confidence,
                description: reason.clone(),
                evidence: vec![ThreatEvidence {
                    evidence_type: "authority_change".to_string(),
                    description: reason,
                    subject: change.account.clone(),
                    supporting_data: Some(json!({
                        "transaction": sig,
                        "authority_type": change.authority_type,
                        "current_authority": change.current_authority,
                        "new_authority": new_auth,
                        "is_inner": change.is_inner,
                    })),
                    observed_at: now,
                    source: "vaultix-detection".to_string(),
                }],
                subject: sig.clone(),
                detected_at: now,
            });
        }
    }

    for (idx, del) in delegations.iter().enumerate() {
        let flagged_delegate = intel.get_address(&del.delegate);
        let is_unlimited_or_large =
            del.amount == u64::MAX || del.amount >= LARGE_DELEGATION_THRESHOLD;

        if flagged_delegate.is_some() || is_unlimited_or_large {
            let (severity, confidence, reason) = if let Some(entry) = flagged_delegate {
                (
                    90,
                    0.92,
                    format!(
                        "Token delegation on {} granted to flagged delegate {} ({})",
                        del.source, del.delegate, entry.label
                    ),
                )
            } else {
                (
                    60,
                    0.68,
                    format!(
                        "Large or unlimited token delegation (amount={}) on {} to {}",
                        del.amount, del.source, del.delegate
                    ),
                )
            };

            detections.push(DetectionResult {
                detection_id: format!("p2-del-{sig}-{idx}"),
                threat_category: "suspicious_token_delegation".to_string(),
                severity,
                confidence,
                description: reason.clone(),
                evidence: vec![ThreatEvidence {
                    evidence_type: "token_delegation".to_string(),
                    description: reason,
                    subject: del.source.clone(),
                    supporting_data: Some(json!({
                        "transaction": sig,
                        "delegate": del.delegate,
                        "owner": del.owner,
                        "amount": del.amount,
                        "mint": del.mint,
                        "is_inner": del.is_inner,
                    })),
                    observed_at: now,
                    source: "vaultix-detection".to_string(),
                }],
                subject: sig.clone(),
                detected_at: now,
            });
        }
    }

    detections
}

/// Runs Priority 3 rules: suspicious drain patterns (multi-transfer sweeps and
/// combined authority/delegation + outgoing transfer sequences).
///
/// Avoids flagging isolated normal transfers solely because of their amount.
pub fn detect_drain_patterns(
    decoded: &DecodedTransaction,
    sol_transfers: &[SolTransfer],
    spl_transfers: &[SplTokenTransfer],
    authority_changes: &[AuthorityChange],
    delegations: &[TokenDelegation],
    now: i64,
) -> Vec<DetectionResult> {
    let mut detections = Vec::new();
    let sig = &decoded.transaction.signature;

    // Count outgoing transfers per source/authority.
    let mut outgoing_counts: HashMap<&str, usize> = HashMap::new();
    for t in sol_transfers {
        *outgoing_counts.entry(t.source.as_str()).or_insert(0) += 1;
    }
    for t in spl_transfers {
        *outgoing_counts.entry(t.authority.as_str()).or_insert(0) += 1;
    }

    for (source, count) in outgoing_counts {
        if count >= 3 {
            let has_auth_or_del = !authority_changes.is_empty() || !delegations.is_empty();
            let severity = if has_auth_or_del { 80 } else { 60 };
            let confidence = if has_auth_or_del { 0.80 } else { 0.62 };
            let reason = format!(
                "Multiple outgoing transfers ({count}) initiated by {source} in a single transaction"
            );

            detections.push(DetectionResult {
                detection_id: format!("p3-multi-{sig}-{source}"),
                threat_category: "suspicious_drain_pattern".to_string(),
                severity,
                confidence,
                description: reason.clone(),
                evidence: vec![ThreatEvidence {
                    evidence_type: "multi_outgoing_transfers".to_string(),
                    description: reason,
                    subject: source.to_string(),
                    supporting_data: Some(json!({
                        "transaction": sig,
                        "outgoing_count": count,
                        "has_authority_or_delegation": has_auth_or_del,
                    })),
                    observed_at: now,
                    source: "vaultix-detection".to_string(),
                }],
                subject: sig.clone(),
                detected_at: now,
            });
        }
    }

    detections
}

/// Runs Priority 4 rules: unusual wallet transaction behavior (repeated failures and bursts).
///
/// These heuristics are behavioral indicators only and must not be treated as proof of fraud.
pub fn detect_unusual_behavior(
    address: &str,
    signatures: &[SignatureInfo],
    now: i64,
) -> Vec<DetectionResult> {
    let mut detections = Vec::new();

    let failed_count = signatures.iter().filter(|s| s.err.is_some()).count();
    if failed_count >= 3 {
        let reason = format!(
            "Wallet {address} has {failed_count} failed transactions in recent history ({} inspected)",
            signatures.len()
        );
        detections.push(DetectionResult {
            detection_id: format!("p4-fail-{address}"),
            threat_category: "repeated_failed_transactions".to_string(),
            severity: 40,
            confidence: 0.55,
            description: reason.clone(),
            evidence: vec![ThreatEvidence {
                evidence_type: "repeated_failed_transactions".to_string(),
                description: reason,
                subject: address.to_string(),
                supporting_data: Some(json!({
                    "failed_count": failed_count,
                    "inspected_count": signatures.len(),
                })),
                observed_at: now,
                source: "vaultix-detection".to_string(),
            }],
            subject: address.to_string(),
            detected_at: now,
        });
    }

    // Check for >= 10 transactions occurring within a 60-second window.
    let mut timestamps: Vec<i64> = signatures.iter().filter_map(|s| s.block_time).collect();
    timestamps.sort_unstable();
    let has_burst = timestamps
        .windows(10)
        .any(|win| win.last().unwrap_or(&0) - win.first().unwrap_or(&0) <= 60);

    if has_burst {
        let reason =
            format!("Wallet {address} executed 10+ transactions within a 60-second window");
        detections.push(DetectionResult {
            detection_id: format!("p4-burst-{address}"),
            threat_category: "unusual_transaction_frequency".to_string(),
            severity: 35,
            confidence: 0.50,
            description: reason.clone(),
            evidence: vec![ThreatEvidence {
                evidence_type: "transaction_frequency_burst".to_string(),
                description: reason,
                subject: address.to_string(),
                supporting_data: Some(json!({
                    "window_seconds": 60,
                    "min_tx_in_window": 10,
                })),
                observed_at: now,
                source: "vaultix-detection".to_string(),
            }],
            subject: address.to_string(),
            detected_at: now,
        });
    }

    detections
}
