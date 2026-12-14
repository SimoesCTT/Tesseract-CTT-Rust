#include <sqlmap_ctt.h>

int ctt_resonance_init(void) {
    srand(time(NULL));
    ctt_state.entropy_seed = ctt_entropy_generate();
    ctt_state.resonance_level = 0.5; /* Initial resonance level */
    return 0;
}

void ctt_resonance_timing(struct timespec *ts) {
    clock_gettime(CLOCK_MONOTONIC, ts);
    nanosleep(&(struct timespec){.tv_nsec = 1000000000 / CTT_RESONANCE_FREQ}, NULL);
}
