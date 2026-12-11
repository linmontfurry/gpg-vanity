#include "vanity.h"
#include "crypto.h"
#include "platform.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <alloca.h>

/* Compile-time check for batch size */
#if defined(__GNUC__) || defined(__clang__)
#define FORCE_INLINE __attribute__((always_inline)) inline
#else
#define FORCE_INLINE inline
#endif

static void fail_worker(gv_search_state *state)
{
    atomic_store_explicit(&state->failed, true, memory_order_relaxed);
    atomic_store_explicit(&state->stop, true, memory_order_relaxed);
}

/* Fast byte comparison for fingerprint matching */
static FORCE_INLINE int match_fast(const uint8_t *fp, const uint8_t *mask, const uint8_t *value, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if ((fp[i] & mask[i]) != value[i]) return 0;
    }
    return 1;
}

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
    uint32_t created;
    time_t previous;
    unsigned matches = 0;

    /* Initialize preimage header (same for all candidates in batch) */
    preimage[0] = 0x99;
    preimage[1] = 0;
    preimage[2] = PGP_ED25519_BODY_LEN;

    previous = (time_t)-1;

    for (unsigned i = 0; i < batch_size; i++) {
        /* Generate Ed25519 key pair */
        if (crypto_ed25519_public(seeds[i], pub)) {
            fail_worker(state);
            *pending_out = *pending_out + (uint64_t)i + 1;
            return matches;
        }

        /* Get current time - only update if needed */
        time_t now = time(NULL);
        if (now == (time_t)-1 || now < 0 || (uint64_t)now > UINT32_MAX || now < previous) {
            fail_worker(state);
            *pending_out = *pending_out + (uint64_t)i + 1;
            return matches;
        }
        previous = now;
        created = (uint32_t)now;

        /* Build public key body */
        uint8_t body[PGP_ED25519_BODY_LEN];
        body[0] = 4;
        body[1] = (uint8_t)(created >> 24);
        body[2] = (uint8_t)(created >> 16);
        body[3] = (uint8_t)(created >> 8);
        body[4] = (uint8_t)created;
        /* Ed25519 parameters: 22,9,0x2b,6,1,4,1,0xda,0x47,0x0f,1,1,7,0x40 */
        static const uint8_t params[14] = {22,9,0x2b,6,1,4,1,0xda,0x47,0x0f,1,1,7,0x40};
        memcpy(body + 5, params, 14);
        memcpy(body + 19, pub, 32);

        /* Copy body to preimage */
        memcpy(preimage + 3, body, PGP_ED25519_BODY_LEN);

        /* Compute SHA-1 fingerprint */
        uint8_t fingerprint[20];
        crypto_sha1(preimage, sizeof(preimage), fingerprint);

        (*pending_out)++;

        /* Check match */
        if (!state->benchmark && match_fast(fingerprint, state->rules.mask, state->rules.value, 20)) {
            /* Check wildcard if present */
            if (state->rules.wildcard_nibbles > 0) {
                /* Verify repeated digit pattern */
                unsigned offset = state->rules.wildcard_nibbles - 1;
                unsigned start_byte = 20 - 1 - offset/2;
                unsigned start_bit = (offset & 1) ? 0 : 4;
                uint8_t first_digit = (fingerprint[start_byte] >> start_bit) & 15;

                int all_same = 1;
                for (unsigned j = 0; j < state->rules.wildcard_nibbles; j++) {
                    unsigned byte_idx = 20 - 1 - j/2;
                    unsigned bit_shift = (j & 1) ? 0 : 4;
                    if (((fingerprint[byte_idx] >> bit_shift) & 15) != first_digit) {
                        all_same = 0;
                        break;
                    }
                }
                if (!all_same) continue;
            }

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

    /* Use larger batch for better performance */
    const unsigned batch_size = config->batch_size > 64 ? 64 : config->batch_size;
    uint8_t (*seeds)[32] = (uint8_t (*)[32])alloca(batch_size * 32);

    uint64_t pending = 0;
    time_t previous = 0;

    while (!atomic_load_explicit(&state->stop, memory_order_relaxed)) {
        /* Get batch of random seeds */
        if (platform_random(seeds, batch_size * 32)) {
            fail_worker(state);
            break;
        }

        /* Process batch */
        unsigned processed = process_batch(state, seeds, batch_size, &pending);
        (void)processed; /* unused */

        /* Update atomic counter */
        atomic_fetch_add_explicit(&state->attempts, pending, memory_order_relaxed);
        pending = 0;

        /* Secure wipe */
        secure_wipe(seeds, batch_size * 32);
    }

    /* Final update */
    atomic_fetch_add_explicit(&state->attempts, pending, memory_order_relaxed);

    /* Secure wipe stack data */
    secure_wipe(seeds, batch_size * 32);

    return NULL;
}
