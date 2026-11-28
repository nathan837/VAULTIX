//! Threat report generation from internal [`TransactionAnalysis`] results.

use vaultix_core::{Result, ThreatEvidence, ThreatReport};

use crate::analysis::TransactionAnalysis;

/// Builds and validates a shared [`ThreatReport`] when an analysis meets `min_severity`.
///
/// Returns `Ok(None)` if no detections were triggered or none meet `min_severity`.
pub fn build_threat_report(
    analysis: &TransactionAnalysis,
    reporter_id: &str,
    report_id: &str,
    min_severity: u8,
) -> Result<Option<ThreatReport>> {
    let Some(primary) = analysis
        .detections
        .iter()
        .max_by_key(|d| d.severity)
        .filter(|d| d.severity >= min_severity)
    else {
        return Ok(None);
    };

    let evidence: Vec<ThreatEvidence> = analysis
        .detections
        .iter()
        .flat_map(|d| d.evidence.iter().cloned())
        .collect();

    let max_confidence = analysis
        .detections
        .iter()
        .map(|d| d.confidence)
        .fold(0.0_f64, f64::max);

    let report = ThreatReport {
        id: report_id.to_string(),
        chain: "solana".to_string(),
        subject: analysis.signature.clone(),
        threat_type: primary.threat_category.clone(),
        severity: primary.severity,
        confidence: max_confidence,
        evidence,
        reporter_id: reporter_id.to_string(),
        timestamp: analysis.risk_assessment.assessed_at,
        signature: None,
    };

    report.validate()?;
    Ok(Some(report))
}
