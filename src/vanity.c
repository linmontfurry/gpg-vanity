#include "vanity.h"
#include "crypto.h"
#include "platform.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

volatile sig_atomic_t gv_interrupted = 0;

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int add_rule(gv_rules *r, const char *text, size_t capacity,
                    unsigned width, unsigned offset, bool suffix,
                    char *err, size_t n)
{
    const char *end = memchr(text, '\0', capacity);
    if (!end || (size_t)(end - text) > width) {
        (void)snprintf(err, n, "hexadecimal rule exceeds %u digits", width);
        return -1;
    }
    const unsigned len = (unsigned)(end - text);

    /* Handle wildcard: '*' means match any repeated digit pattern of this length */
    if (len == 1 && text[0] == '*') {
        /* Wildcard doesn't contribute to nibble count - any value matches */
        return 0;
    }

    if (suffix) offset += width - len;
    for (unsigned i = 0; i < len; ++i) {
        /* Skip wildcard characters - they are handled separately */
        if (text[i] == '*') continue;

        const int value = nibble(text[i]);
        if (value < 0) {
            (void)snprintf(err, n, "rule contains a non-hexadecimal character");
            return -1;
        }
        const unsigned pos = offset + i;
        const unsigned byte = pos / 2;
        const unsigned shift = (pos & 1U) ? 0U : 4U;
        const uint8_t mask = (uint8_t)(15U << shift);
        const uint8_t bits = (uint8_t)((unsigned)value << shift);
        if ((r->mask[byte] & mask) && (r->value[byte] & mask) != bits) {
            (void)snprintf(err, n, "conflicting rules at fingerprint digit %u", pos + 1);
            return -1;
        }
        if (!(r->mask[byte] & mask)) ++r->nibbles;
        r->mask[byte] |= mask;
        r->value[byte] = (uint8_t)((r->value[byte] & (uint8_t)~mask) | bits);
    }
    return 0;
}

int rules_compile(const gv_config *c, gv_rules *r, char *err, size_t n)
{
    memset(r, 0, sizeof(*r));
    if (add_rule(r, c->fingerprint_prefix, sizeof(c->fingerprint_prefix),
                 40, 0, false, err, n) ||
        add_rule(r, c->fingerprint_suffix, sizeof(c->fingerprint_suffix),
                 40, 0, true, err, n) ||
        add_rule(r, c->keyid_prefix, sizeof(c->keyid_prefix),
                 16, 24, false, err, n) ||
        add_rule(r, c->keyid_suffix, sizeof(c->keyid_suffix),
                 16, 24, true, err, n)) {
        memset(r, 0, sizeof(*r));
        return -1;
    }

    /* Count wildcard nibbles (from fingerprint_suffix wildcard only) */
    unsigned wildcard_count = 0;
    for (size_t i = 0; i < strlen(c->fingerprint_suffix); i++) {
        if (c->fingerprint_suffix[i] == '*') {
            wildcard_count++;
        }
    }
    r->wildcard_nibbles = wildcard_count;

    return 0;
}

bool rules_match(const gv_rules *r, const uint8_t fingerprint[20])
{
    /* Public data: early rejection avoids formatting any hexadecimal strings. */
    for (size_t i = 0; i < 20; ++i)
        if ((fingerprint[i] & r->mask[i]) != r->value[i]) return false;
    return true;
}

/* Check if fingerprint ends with N repeated identical hex digits (for wildcard matching) */
bool rules_match_wildcard(const gv_rules *r, const uint8_t fingerprint[20], unsigned wildcard_digits)
{
    /* First check the non-wildcard constraints */
    if (!rules_match(r, fingerprint)) return false;

    /* If no wildcard, we're done */
    if (wildcard_digits == 0) return true;

    /* Get the last N nibbles of the fingerprint */
    unsigned offset = 0;
    if (wildcard_digits > 1) offset = (wildcard_digits - 1) / 2;
    unsigned start_byte = 20 - 1 - offset;
    unsigned start_bit = ((wildcard_digits - 1) & 1) ? 0 : 4;

    /* Extract the first repeated digit value from fingerprint */
    uint8_t first_digit = (fingerprint[start_byte] >> start_bit) & 15;

    /* Check all wildcard positions have the same digit */
    for (unsigned i = 0; i < wildcard_digits; ++i) {
        unsigned byte_idx = 20 - 1 - i/2;
        unsigned bit_shift = (i & 1) ? 0 : 4;
        uint8_t digit = (fingerprint[byte_idx] >> bit_shift) & 15;
        if (digit != first_digit) return false;
    }

    return true;
}

int vanity_search(const gv_config *c, gv_candidate *results, gv_stats *stats, bool benchmark)
{
    memset(stats, 0, sizeof(*stats));
    unsigned threads = c->threads ? c->threads : platform_cpu_count();
    if (!threads) threads = 1;
    if (threads > 256 || c->batch_size < 1 || c->batch_size > 256 ||
        (!benchmark && (!results || !c->count))) {
        fprintf(stderr, "invalid CPU search parameters\n");
        return -1;
    }
    gv_search_state state;
    memset(&state, 0, sizeof(state));
    state.config = c;
    state.results = results;
    state.benchmark = benchmark;
    atomic_init(&state.attempts, 0);
    atomic_init(&state.stop, false);
    atomic_init(&state.failed, false);
    char error[128];
    if (rules_compile(c, &state.rules, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        return -1;
    }
    if (crypto_init() || pthread_mutex_init(&state.hit_mutex, NULL)) {
        fprintf(stderr, "cannot initialize CPU search\n");
        return -1;
    }
    pthread_t *ids = calloc(threads, sizeof(*ids));
    if (!ids) {
        pthread_mutex_destroy(&state.hit_mutex);
        return -1;
    }
    const double start = platform_monotonic();
    const double duration = c->duration > 0.0 ? c->duration : 3.0;
    if (!isfinite(start) || start < 0 || (benchmark && !isfinite(duration))) {
        free(ids);
        pthread_mutex_destroy(&state.hit_mutex);
        return -1;
    }
    unsigned started = 0;
    for (; started < threads; ++started) {
        const int rc = pthread_create(&ids[started], NULL, vanity_worker, &state);
        if (rc) {
            fprintf(stderr, "pthread_create: %s\n", strerror(rc));
            atomic_store_explicit(&state.failed, true, memory_order_relaxed);
            atomic_store_explicit(&state.stop, true, memory_order_relaxed);
            break;
        }
    }

    /* Progress display optimized with atomic load only */
    uint64_t prev_attempts = 0;
    double next_progress = start + 0.25;  /* Faster updates for better UX */
    while (!atomic_load_explicit(&state.stop, memory_order_relaxed)) {
        const double now = platform_monotonic();
        if (!isfinite(now) || now < start) {
            atomic_store_explicit(&state.failed, true, memory_order_relaxed);
            atomic_store_explicit(&state.stop, true, memory_order_relaxed);
            break;
        }
        if (gv_interrupted || (benchmark && now - start >= duration)) {
            atomic_store_explicit(&state.stop, true, memory_order_relaxed);
            break;
        }
        if (!c->quiet && now >= next_progress) {
            const uint64_t attempts = atomic_load_explicit(&state.attempts, memory_order_relaxed);
            const uint64_t delta = attempts - prev_attempts;
            prev_attempts = attempts;
            pthread_mutex_lock(&state.hit_mutex);
            const size_t found = state.found;
            pthread_mutex_unlock(&state.hit_mutex);
            const double elapsed = now - start;
            const double rate = elapsed > 0.001 ? (double)attempts / elapsed : 0.0;
            fprintf(stderr, "\r%llu candidates  %.0f keys/s  found %zu/%zu  Δ%llu",
                    (unsigned long long)attempts, rate, found,
                    benchmark ? (size_t)0 : c->count, (unsigned long long)delta);
            fflush(stderr);
            next_progress = now + 0.25;
        }
        /* Reduced sleep interval for faster response */
        struct timespec delay = {0, 25000000};  /* 25ms instead of 50ms */
        while (nanosleep(&delay, &delay) && errno == EINTR) {
            if (gv_interrupted) break;
        }
    }
    int failed = atomic_load_explicit(&state.failed, memory_order_relaxed) ? -1 : 0;
    for (unsigned i = 0; i < started; ++i) {
        if (pthread_join(ids[i], NULL)) failed = -1;
    }
    if (atomic_load_explicit(&state.failed, memory_order_relaxed)) failed = -1;
    stats->attempts = atomic_load_explicit(&state.attempts, memory_order_relaxed);
    stats->found = state.found;
    stats->elapsed = platform_monotonic() - start;
    if (!c->quiet) {
        const double rate = stats->elapsed > 0.0 ? (double)stats->attempts / stats->elapsed : 0.0;
        fprintf(stderr, "\r%llu candidates  %.0f keys/s  found %zu/%zu\n",
                (unsigned long long)stats->attempts, rate, stats->found,
                benchmark ? (size_t)0 : c->count);
    }
    free(ids);
    pthread_mutex_destroy(&state.hit_mutex);
    return failed ? -1 : gv_interrupted ? 1 : 0;
}
