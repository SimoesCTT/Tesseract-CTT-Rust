#ifndef SQLMAP_CTT_H
#define SQLMAP_CTT_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <curl/curl.h>

/* CTT Constants */
#define CTT_RESONANCE_FREQ 587000 /* 587 kHz */
#define CTT_CONVERGENCE_COEFF 0.85
#define MAX_PAYLOADS 10
#define MAX_TIMELINES 4
#define ALPHA 0.0072973525693 /* Fine-structure constant */
#define PLANCK_ENERGY 1.9561e9 /* Planck energy in Joules */
#define C_SPEED 299792458 /* Speed of light in m/s */
#define HBAR 1.054571817e-34 /* Reduced Planck constant in J·s */
#define SIGMA (0.03 * CTT_RESONANCE_FREQ) /* Standard deviation for resonance */
#define M_T 0.0 /* T-field quantum mass */
#define G_COUPLING 1.0 /* Classical coupling constant */
#define KAPPA_E 1.0 /* Quantum coupling constant */

/* CTT State Structure */
struct ctt_state {
    float resonance_level;     /* Resonance level (0.3 - 1.8) */
    unsigned long entropy_seed; /* Hardware entropy seed */
    float convergence_score;   /* Timeline convergence score */
};

/* SQLi Payload Structure */
struct sqli_payload {
    char *payload;            /* SQL injection payload */
    struct timespec timestamp; /* Resonance timestamp */
    float response_time;      /* Server response time */
    float xi;                 /* Timeline coordinate (0 to 1) */
    float psi;                /* Timeline state function value */
    char *response;           /* HTTP response content */
    size_t response_len;      /* Response length */
    int is_vulnerable;        /* Vulnerability flag */
};

/* Parameter Structure */
struct param {
    char *name;               /* Parameter name */
    char *value;              /* Parameter value */
    int is_submit;            /* Flag for submit buttons */
};

/* Global CTT State */
extern struct ctt_state ctt_state;

/* Function Prototypes */
int ctt_resonance_init(void);
void ctt_resonance_timing(struct timespec *ts);
unsigned long ctt_entropy_generate(void);
float ctt_convergence_analyze(struct sqli_payload *payloads, int count);
void ctt_amplification_prioritize(struct sqli_payload *payloads, int count, const char *param);
int parse_form_parameters(const char *html, struct param **params, int *param_count, char **form_action);
int parse_query_parameters(const char *url, struct param **params, int *param_count);
void free_parameters(struct param *params, int param_count);
char *build_url_with_params(const char *base_url, struct param *params, int param_count, const char *payload, const char *target_param);
char *build_post_data(struct param *params, int param_count, const char *payload, const char *target_param);
void enumerate_database(CURL *curl, const char *base_url, struct param *params, int param_count, const char *vulnerable_param);

#endif /* SQLMAP_CTT_H */
