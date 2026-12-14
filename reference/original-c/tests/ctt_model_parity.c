#include <sqlmap_ctt.h>
#include <assert.h>
#include <math.h>

int main(void) {
    struct sqli_payload p[2] = {0};
    p[0].xi = 0.25f; p[0].psi = expf(-0.25f * 0.25f); p[0].response_time = 0.4f; p[0].is_vulnerable = 0;
    p[1].xi = 0.75f; p[1].psi = expf(-0.75f * 0.75f); p[1].response_time = 0.2f; p[1].is_vulnerable = 1;
    float result = ctt_convergence_analyze(p, 2);
    assert(isfinite(result));
    assert(result > 0.0f);
    assert(ctt_convergence_analyze(NULL, 0) == 0.0f);
    p[0].response_time = -1.0f;
    float negative_latency = ctt_convergence_analyze(p, 1);
    assert(negative_latency == 0.0f);
    return 0;
}
