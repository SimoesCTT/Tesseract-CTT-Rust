#include <sqlmap_ctt.h>

float ctt_convergence_analyze(struct sqli_payload *payloads, int count) {
    float score = 0.0;
    /* Temporal Wavefunction: Ψ(t) = ∫_{0}^{1} c(ξ) ψ(t, ξ) dξ */
    for (int i = 0; i < count; i++) {
        float xi = payloads[i].xi;
        float c_xi = exp(-xi * xi); /* c(ξ) = e^{-ξ^2} */
        float psi_t_xi = payloads[i].psi; /* ψ(t, ξ) */
        float vuln_weight = payloads[i].is_vulnerable ? 2.0 : 1.0;
        float response_time = payloads[i].response_time < 0 ? 0.0 : payloads[i].response_time;
        score += c_xi * psi_t_xi * response_time * CTT_CONVERGENCE_COEFF * vuln_weight;
    }
    return count > 0 ? score / count : 0.0;
}
