#include <sqlmap_ctt.h>

void ctt_amplification_prioritize(struct sqli_payload *payloads, int count, const char *param) {
    if (!param) {
        fprintf(stderr, "ERROR: Invalid parameter in ctt_amplification_prioritize\n");
        return;
    }
    printf("Prioritizing payloads for parameter: %s\n", param);
    for (int i = 0; i < count; i++) {
        /* T-Field Equation: ∂²χ / ∂t² + m_T² χ = g ρ(t, ξ) + κ_E ρ_Q(t, ξ) */
        float response_time = payloads[i].response_time < 0 ? 0.0 : payloads[i].response_time;
        float chi = response_time * G_COUPLING + KAPPA_E * payloads[i].psi;
        /* Mass Modulation: m(f) = m_0 * [1 + 0.17 * exp(-(f - f_res)^2 / (2σ^2))] */
        float freq_diff = CTT_RESONANCE_FREQ - 587000.0;
        float sigma = SIGMA;
        float amplification = 1.0 + 0.17 * exp(-(freq_diff * freq_diff) / (2 * sigma * sigma));
        if (response_time * amplification * chi > 0.5 || payloads[i].is_vulnerable) {
            printf("High-impact payload: %s (amplified response: %.3f, T-field: %.3f, vulnerable: %s)\n",
                   payloads[i].payload, response_time * amplification, chi,
                   payloads[i].is_vulnerable ? "yes" : "no");
        }
    }
}
