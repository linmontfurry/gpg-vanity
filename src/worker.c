#include "vanity.h"
#include "crypto.h"
#include "platform.h"
#include "sha1_block.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _MSC_VER
#include <malloc.h>
#define alloca _alloca
#define ALIGN_CACHE __declspec(align(CACHE_LINE_SIZE))
#else
#include <alloca.h>
#define ALIGN_CACHE __attribute__((aligned(CACHE_LINE_SIZE)))
#endif

/* Compile-time check for batch size */
#if defined(__GNUC__) || defined(__clang__)
#define FORCE_INLINE __attribute__((always_inline)) inline
#define UNROLL_LOOP _Pragma("unroll")
#elif defined(_MSC_VER)
#define FORCE_INLINE __forceinline
#define UNROLL_LOOP __pragma(unroll)
#else
#define FORCE_INLINE inline
#define UNROLL_LOOP
#endif

/* Cache line alignment for better memory access */
#define CACHE_LINE_SIZE 64

static void fail_worker(gv_search_state *state)
{
    atomic_store_explicit(&state->failed, true, memory_order_relaxed);
    atomic_store_explicit(&state->stop, true, memory_order_relaxed);
}

#if !((defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)) && defined(__SSE2__))
/* Fast byte comparison for fingerprint matching - unrolled for 20 bytes */
static FORCE_INLINE int match_fast(const uint8_t *fp, const uint8_t *mask, const uint8_t *value)
{
    /* Unrolled loop for 20-byte fingerprint comparison */
    return (((fp[0] & mask[0]) == value[0]) &
            ((fp[1] & mask[1]) == value[1]) &
            ((fp[2] & mask[2]) == value[2]) &
            ((fp[3] & mask[3]) == value[3]) &
            ((fp[4] & mask[4]) == value[4]) &
            ((fp[5] & mask[5]) == value[5]) &
            ((fp[6] & mask[6]) == value[6]) &
            ((fp[7] & mask[7]) == value[7]) &
            ((fp[8] & mask[8]) == value[8]) &
            ((fp[9] & mask[9]) == value[9]) &
            ((fp[10] & mask[10]) == value[10]) &
            ((fp[11] & mask[11]) == value[11]) &
            ((fp[12] & mask[12]) == value[12]) &
            ((fp[13] & mask[13]) == value[13]) &
            ((fp[14] & mask[14]) == value[14]) &
            ((fp[15] & mask[15]) == value[15]) &
            ((fp[16] & mask[16]) == value[16]) &
            ((fp[17] & mask[17]) == value[17]) &
            ((fp[18] & mask[18]) == value[18]) &
            ((fp[19] & mask[19]) == value[19]));
}
#endif

/* Vectorized fingerprint match using 128-bit loads if available */
#if defined(_M_X64) || defined(__SSE2__)
#include <emmintrin.h>

static FORCE_INLINE int match_fast_sse2(const uint8_t *fp, const uint8_t *mask, const uint8_t *value)
{
    /* Compare 16 bytes at a time using SSE2 */
    __m128i fp1 = _mm_loadu_si128((const __m128i*)fp);
    __m128i mask1 = _mm_loadu_si128((const __m128i*)mask);
    __m128i value1 = _mm_loadu_si128((const __m128i*)value);

    __m128i And1 = _mm_and_si128(fp1, mask1);
    __m128i Eq1 = _mm_cmpeq_epi8(And1, value1);
    uint32_t mask1_res = (uint32_t)_mm_movemask_epi8(Eq1);

    /* The fingerprint has 20 bytes. Do not issue a 16-byte load at fp+16,
       which would read twelve bytes past the object on x86. */
    if (mask1_res != 0xFFFF) return 0;
    return ((fp[16] & mask[16]) == value[16]) &
           ((fp[17] & mask[17]) == value[17]) &
           ((fp[18] & mask[18]) == value[18]) &
           ((fp[19] & mask[19]) == value[19]);
}
#endif

/* Process a batch of seeds and check for matches */
static FORCE_INLINE unsigned process_batch(
    gv_search_state *state,
    uint8_t (*seeds)[32],
    unsigned batch_size,
    uint64_t *pending_out
) {
    const gv_config *config = state->config;
    uint8_t preimage[3 + PGP_ED25519_BODY_LEN];
    uint8_t pub[32];
    unsigned matches = 0;

    /* Initialize preimage header (same for all candidates in batch) */
    preimage[0] = 0x99;
    preimage[1] = 0;
    preimage[2] = PGP_ED25519_BODY_LEN;
    preimage[3] = 4;
    static const uint8_t params[14] = {22,9,0x2b,6,1,4,1,0xda,0x47,0x0f,1,1,7,0x40};
    memcpy(preimage + 8, params, sizeof(params));

    /* Pre-compute mask and value for fast comparison */
    const uint8_t *r_mask = state->rules.mask;
    const uint8_t *r_value = state->rules.value;

    for (unsigned i = 0; i < batch_size; i++) {
        /* Generate Ed25519 key pair */
        if (crypto_ed25519_public(seeds[i], pub)) {
            fail_worker(state);
            *pending_out = *pending_out + (uint64_t)i + 1;
            return matches;
        }

        /* The v4 packet body contains the real creation second. */
        time_t now = time(NULL);
        if (now == (time_t)-1 || now < 0 || (uint64_t)now > UINT32_MAX) {
            fail_worker(state);
            *pending_out = *pending_out + (uint64_t)i + 1;
            return matches;
        }
        uint32_t created = (uint32_t)now;
        preimage[4] = (uint8_t)(created >> 24);
        preimage[5] = (uint8_t)(created >> 16);
        preimage[6] = (uint8_t)(created >> 8);
        preimage[7] = (uint8_t)created;
        memcpy(preimage + 22, pub, sizeof(pub));

        /* Compute SHA-1 fingerprint */
        uint8_t fingerprint[20];
        sha1_54(preimage, fingerprint);

        (*pending_out)++;

        /* Check match */
        if (!state->benchmark) {
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SSE2__)
            if (!match_fast_sse2(fingerprint, r_mask, r_value)) continue;
#else
            if (!match_fast(fingerprint, r_mask, r_value)) continue;
#endif
            if (!rules_match(&state->rules, fingerprint)) continue;

            /* Record hit */
            pthread_mutex_lock(&state->hit_mutex);
            if (state->found < config->count && !atomic_load_explicit(&state->stop, memory_order_relaxed)) {
                /* Store candidate data */
                gv_candidate *c = &state->results[state->found];
                memcpy(c->seed, seeds[i], 32);
                memcpy(c->public_key, pub, 32);
                memcpy(c->fingerprint, fingerprint, 20);
                c->created = created;
                state->found++;

                if (state->found == config->count) {
                    atomic_store_explicit(&state->stop, true, memory_order_relaxed);
                }
            }
            pthread_mutex_unlock(&state->hit_mutex);
            matches++;
        }
    }

    return matches;
}

void *vanity_worker(void *arg)
{
    gv_search_state *state = arg;
    const gv_config *config = state->config;
    platform_tune_worker();

    /* Use larger batch for better performance - tune for CPU cache */
    const unsigned batch_size = config->batch_size > 128 ? 128 : config->batch_size;
    /* Align to cache line to avoid false sharing */
    ALIGN_CACHE uint8_t (*seeds)[32] = (uint8_t (*)[32])alloca(batch_size * 32);

    uint64_t pending = 0;

    while (!atomic_load_explicit(&state->stop, memory_order_relaxed)) {
        /* Get batch of random seeds */
        if (platform_random(seeds, batch_size * 32)) {
            fail_worker(state);
            break;
        }

        /* Process batch */
        unsigned processed = process_batch(state, seeds, batch_size, &pending);
        (void)processed; /* unused */

        /* Update atomic counter. The next random fill overwrites these seeds. */
        atomic_fetch_add_explicit(&state->attempts, pending, memory_order_relaxed);
        pending = 0;
    }

    /* Final update */
    atomic_fetch_add_explicit(&state->attempts, pending, memory_order_relaxed);

    /* Secure wipe stack data */
    secure_wipe(seeds, batch_size * 32);

    return NULL;
}
