//! Explainable heuristic risk scoring engine (0–100).

use std::collections::BTreeSet;

use vaultix_core::{DetectionResult, Result, RiskAssessment, RiskLevel};

/// Computes an explainable [`RiskAssessment`] (`0..=100`) from triggered [`DetectionResult`]s.
///
/// The score is a deterministic heuristic, not a calibrated probability of fraud.
pub fn score_detections(
    subject: &str,
    detections: &[DetectionResult],
    assessed_at: i64,
) -> Result<RiskAssessment> {
    if detections.is_empty() {
        let risk_level = RiskLevel::try_from_score(0)?;
        return Ok(RiskAssessment {
            subject: subject.to_string(),
            risk_score: 0,
            risk_level,
            reasons: vec!["No suspicious patterns detected by MVP rules".to_string()],
            assessed_at,
        });
    }

    // Base score: highest confidence-weighted severity among detections.
    let max_weighted = detections
        .iter()
        .map(|d| (f64::from(d.severity) * d.confidence).round() as u16)
        .max()
        .unwrap_or(0);

    // Bonus for corroborating distinct threat categories (+8 per additional category, capped at +20).
    let categories: BTreeSet<&str> = detections
        .iter()
        .map(|d| d.threat_category.as_str())
        .collect();
    let category_bonus = ((categories.len().saturating_sub(1)) * 8).min(20) as u16;

    let raw_score = (max_weighted + category_bonus).min(100) as u8;
    let risk_level = RiskLevel::try_from_score(raw_score)?;

    let reasons: Vec<String> = detections
        .iter()
        .map(|d| {
            format!(
                "[{}] {} (severity={}, confidence={:.2})",
                d.threat_category, d.description, d.severity, d.confidence
            )
        })
        .collect();

    Ok(RiskAssessment {
        subject: subject.to_string(),
        risk_score: raw_score,
        risk_level,
        reasons,
        assessed_at,
    })
}

#[cfg(test)]
mod tests {
    use vaultix_core::{DetectionResult, RiskLevel};

    use super::score_detections;

    // Verifies empty detections produce Low (0) and multi-category detections elevate score safely <= 100.
    #[test]
    fn scores_empty_and_multiple_detections_explainably() {
        let clean = score_detections("sig-clean", &[], 1_700_000_000).expect("clean score");
        assert_eq!(clean.risk_score, 0);
        assert_eq!(clean.risk_level, RiskLevel::Low);

        let d1 = DetectionResult {
            detection_id: "d1".to_string(),
            threat_category: "known_malicious_address".to_string(),
            severity: 85,
            confidence: 0.9,
            description: "Interacted with flagged address".to_string(),
            evidence: vec![],
            subject: "sig-1".to_string(),
            detected_at: 1_700_000_000,
        };
        let d2 = DetectionResult {
            detection_id: "d2".to_string(),
            threat_category: "suspicious_drain_pattern".to_string(),
            severity: 80,
            confidence: 0.8,
            description: "Multiple outgoing transfers".to_string(),
            evidence: vec![],
            subject: "sig-1".to_string(),
            detected_at: 1_700_000_000,
        };

        let high = score_detections("sig-1", &[d1, d2], 1_700_000_000).expect("high score");
        assert!(high.risk_score >= 75 && high.risk_score <= 100);
        assert_eq!(high.risk_level, RiskLevel::Critical);
        assert_eq!(high.reasons.len(), 2);
    }
}
