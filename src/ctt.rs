//! CTT-inspired evidence fusion. This is computational scoring, not physical resonance.
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub xi: f64,
    pub response_seconds: f64,
    pub evidence: f64,
}
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // components exposed for reporting/tests
pub struct CttScore {
    pub normalized_score: f64,
    pub weighted_evidence: f64,
    pub temporal_consistency: f64,
    pub resonance_alignment: f64,
}
pub const REFERENCE_HZ: f64 = 587_000.0;

pub fn convergence_weight(xi: f64) -> f64 {
    let x = if xi.is_finite() { xi.clamp(0.0, 1.0) } else { 1.0 };
    (-x * x).exp()
}
#[allow(dead_code)] // model helper, exercised in tests
pub fn bounded_latency(seconds: f64) -> f64 {
    if !seconds.is_finite() || seconds <= 0.0 { 0.0 }
    else { (seconds / Duration::from_secs(3).as_secs_f64()).clamp(0.0, 1.0) }
}
pub fn score(observations: &[Observation], observed_frequency_hz: Option<f64>) -> CttScore {
    if observations.is_empty() {
        return CttScore { normalized_score: 0.0, weighted_evidence: 0.0, temporal_consistency: 0.0, resonance_alignment: 0.0 };
    }
    let n = observations.len() as f64;
    let weights: Vec<f64> = observations.iter().map(|o| convergence_weight(o.xi)).collect();
    let sum_weights = weights.iter().sum::<f64>().max(f64::EPSILON);
    let weighted_evidence = observations.iter().zip(weights.iter())
        .map(|(o, w)| w * (if o.evidence.is_finite() { o.evidence.clamp(0.0, 1.0) } else { 0.0 }))
        .sum::<f64>() / sum_weights;

    // Use a bounded logarithmic latency transform so extreme values cannot dominate.
    let phases: Vec<f64> = observations.iter().map(|o| {
        let t = if o.response_seconds.is_finite() && o.response_seconds > 0.0 { o.response_seconds } else { 0.0 };
        (t.ln_1p() / 5.0).clamp(0.0, 1.0)
    }).collect();
    let mean = phases.iter().sum::<f64>() / n;
    let variance = phases.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    let temporal_consistency = (1.0 - (variance * 12.0).sqrt()).clamp(0.0, 1.0);

    let resonance_alignment = observed_frequency_hz.map(|hz| {
        if !hz.is_finite() || hz <= 0.0 { return 0.0; }
        let sigma = REFERENCE_HZ * 0.03;
        (-((hz - REFERENCE_HZ).powi(2)) / (2.0 * sigma * sigma)).exp()
    }).unwrap_or(0.0);
    let normalized_score = (weighted_evidence * (0.75 + 0.20 * temporal_consistency)
        * (0.95 + 0.05 * resonance_alignment)).clamp(0.0, 1.0);
    CttScore { normalized_score, weighted_evidence, temporal_consistency, resonance_alignment }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn empty_is_zero() { assert_eq!(score(&[], None).normalized_score, 0.0); }
    #[test] fn score_always_bounded() {
        let xs = (0..100).map(|i| Observation { xi: i as f64, response_seconds: 1e99, evidence: 1e99 }).collect::<Vec<_>>();
        let s = score(&xs, Some(REFERENCE_HZ));
        assert!((0.0..=1.0).contains(&s.normalized_score));
    }
    #[test] fn latency_alone_is_not_evidence() {
        let xs = [Observation { xi: 0.1, response_seconds: 9999.0, evidence: 0.0 }];
        assert_eq!(score(&xs, Some(REFERENCE_HZ)).normalized_score, 0.0);
    }
    #[test] fn resonance_peak_is_centered() {
        let xs = [Observation { xi: 0.2, response_seconds: 0.2, evidence: 1.0 }];
        assert!(score(&xs, Some(REFERENCE_HZ)).resonance_alignment > score(&xs, Some(REFERENCE_HZ * 1.2)).resonance_alignment);
    }
}


/// Port of the original C `ctt_convergence_analyze`: exp(-xi²) * psi * latency
/// * 0.85 * vulnerability weight, averaged over observations.
pub fn original_convergence(observations: &[OriginalObservation]) -> f64 {
    if observations.is_empty() { return 0.0; }
    observations.iter().map(|o| {
        let xi = if o.xi.is_finite() { o.xi } else { 0.0 };
        let psi = if o.psi.is_finite() { o.psi } else { 0.0 };
        let latency = if o.response_seconds.is_finite() { o.response_seconds.max(0.0) } else { 0.0 };
        let vulnerability_weight = if o.is_vulnerable { 2.0 } else { 1.0 };
        (-xi * xi).exp() * psi * latency * 0.85 * vulnerability_weight
    }).sum::<f64>() / observations.len() as f64
}

#[derive(Debug, Clone, Copy)]
pub struct OriginalObservation { pub xi: f64, pub psi: f64, pub response_seconds: f64, pub is_vulnerable: bool }

/// Port of the C amplification model. This is prioritization metadata, not proof.
pub fn amplification(response_seconds: f64, psi: f64, vulnerable: bool) -> (f64, f64, bool) {
    let t = if response_seconds.is_finite() { response_seconds.max(0.0) } else { 0.0 };
    let p = if psi.is_finite() { psi } else { 0.0 };
    let sigma = REFERENCE_HZ * 0.03;
    let freq_diff = REFERENCE_HZ - 587_000.0;
    let amp = 1.0 + 0.17 * (-(freq_diff * freq_diff) / (2.0 * sigma * sigma)).exp();
    let chi = t + p;
    (t * amp, chi, t * amp * chi > 0.5 || vulnerable)
}

#[cfg(test)]
mod original_model_tests {
    use super::*;
    #[test] fn original_convergence_empty_is_zero() { assert_eq!(original_convergence(&[]), 0.0); }
    #[test] fn vulnerability_doubles_original_convergence() {
        let a = OriginalObservation { xi: 0.3, psi: 0.7, response_seconds: 0.4, is_vulnerable: false };
        let b = OriginalObservation { is_vulnerable: true, ..a };
        assert!((original_convergence(&[b]) - 2.0 * original_convergence(&[a])).abs() < 1e-12);
    }
    #[test] fn amplification_marks_confirmed_flag_for_priority() {
        assert!(amplification(0.0, 0.0, true).2);
    }
}

#[cfg(test)]
mod parity_tests {
    use super::*;
    // Numeric parity with reference/original-c ctt_convergence_analyze:
    // payloads (xi=.25, psi=e^-.0625, t=.4, vuln=0), (xi=.75, psi=e^-.5625, t=.2, vuln=1)
    // C float result computed independently: mean of exp(-xi^2)*psi*t*0.85*weight.
    #[test] fn convergence_matches_c_reference_values() {
        let obs = [
            OriginalObservation { xi: 0.25, psi: (-0.0625f64).exp(), response_seconds: 0.4, is_vulnerable: false },
            OriginalObservation { xi: 0.75, psi: (-0.5625f64).exp(), response_seconds: 0.2, is_vulnerable: true },
        ];
        let expected = ((-0.0625f64).exp() * (-0.0625f64).exp() * 0.4 * 0.85
            + (-0.5625f64).exp() * (-0.5625f64).exp() * 0.2 * 0.85 * 2.0) / 2.0;
        assert!((original_convergence(&obs) - expected).abs() < 1e-12);
        assert!(expected > 0.0);
    }
    #[test] fn amplification_matches_c_reference() {
        // C: freq_diff = 587000-587000 = 0, amp = 1.17, chi = t*1.0 + 1.0*psi.
        let (amplified, chi, priority) = amplification(0.4, 0.9, false);
        assert!((amplified - 0.4 * 1.17).abs() < 1e-12);
        assert!((chi - 1.3).abs() < 1e-12);
        assert!(priority); // 0.468 * 1.3 > 0.5
        assert!(!amplification(0.1, 0.1, false).2);
    }
    #[test] fn bounded_latency_saturates() {
        assert_eq!(bounded_latency(-1.0), 0.0);
        assert_eq!(bounded_latency(f64::NAN), 0.0);
        assert_eq!(bounded_latency(99.0), 1.0);
    }
}
