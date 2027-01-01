#ifndef GV_VANITY_H
#define GV_VANITY_H
#include "config.h"
#include "openpgp.h"
#include <signal.h>
#include <stdatomic.h>
#ifdef _WIN32
#include "pthread_fixes.h"
#else
#include <pthread.h>
#endif
typedef struct { uint8_t mask[20], value[20], star[20]; unsigned nibbles; } gv_rules;
typedef struct { uint64_t attempts; size_t found; double elapsed; } gv_stats;
extern volatile sig_atomic_t gv_interrupted;
int rules_compile(const gv_config *c, gv_rules *r, char *err, size_t n);
bool rules_match(const gv_rules *r, const uint8_t fingerprint[20]);
int vanity_search(const gv_config *c, gv_candidate *results, gv_stats *stats, bool benchmark);
int vanity_search_sweep(const gv_config *c, gv_candidate *results, gv_stats *stats, bool benchmark);
/* Worker internals: configuration and rules are immutable after startup. */
typedef struct {
    const gv_config *config;
    gv_rules rules;
    gv_candidate *results;
    atomic_uint_fast64_t attempts;
    atomic_bool stop, failed;
    pthread_mutex_t hit_mutex;
    size_t found;
    bool benchmark;
} gv_search_state;
void *vanity_worker(void *arg);
#endif
