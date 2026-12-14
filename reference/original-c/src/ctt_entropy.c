#include <sqlmap_ctt.h>

unsigned long ctt_entropy_generate(void) {
    unsigned long seed;
    FILE *urandom = fopen("/dev/urandom", "r");
    if (urandom) {
        fread(&seed, sizeof(seed), 1, urandom);
        fclose(urandom);
    } else {
        seed = rand();
    }
    return seed;
}
