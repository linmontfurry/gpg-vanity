#include "vanity.h"
#include "crypto.h"
#include "fingerprint.h"
#include "platform.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void run_search(unsigned threads)
{
    gv_config config;
    memset(&config, 0, sizeof(config));
    config.threads = threads;
    config.batch_size = 32;
    config.count = 8;
    config.quiet = true;
    strcpy(config.keyid_suffix, "A");
    gv_candidate results[8];
    memset(results, 0, sizeof(results));
    gv_stats stats;
    const time_t before = time(NULL);
    assert(vanity_search(&config, results, &stats, false) == 0);
    const time_t after = time(NULL);
    assert(stats.found == 8 && stats.attempts >= stats.found && stats.elapsed >= 0.0);
    for (size_t i = 0; i < stats.found; ++i) {
        uint8_t pub[32], body[PGP_ED25519_BODY_LEN], fp[20];
        assert(!crypto_ed25519_public(results[i].seed, pub));
        assert(!memcmp(pub, results[i].public_key, sizeof(pub)));
        pgp_ed25519_body(pub, results[i].created, body);
        assert(!fingerprint_v4(body, sizeof(body), fp));
        assert(!memcmp(fp, results[i].fingerprint, sizeof(fp)));
        assert((fp[19] & 15) == 10);
        assert(results[i].created >= (uint64_t)before && results[i].created <= (uint64_t)after);
        for (size_t j = 0; j < i; ++j) {
            assert(memcmp(results[i].seed, results[j].seed, 32));
            assert(memcmp(results[i].fingerprint, results[j].fingerprint, 20));
        }
    }
    secure_wipe(results, sizeof(results));
}

static void run_fast(const char *backend)
{
    gv_config config;
    config_defaults(&config);
    config.threads = 2;
    config.count = 4;
    config.quiet = true;
    assert(strlen(backend) < sizeof(config.backend));
    memcpy(config.backend, backend, strlen(backend) + 1);
    strcpy(config.keyid_suffix, "A");
    gv_candidate results[4];
    memset(results, 0, sizeof(results));
    gv_stats stats;
    const time_t after_limit = time(NULL);
    assert(vanity_search(&config, results, &stats, false) == 0);
    assert(stats.found == 4 && stats.attempts >= stats.found);
    for (size_t i = 0; i < stats.found; ++i) {
        uint8_t pub[32], body[PGP_ED25519_BODY_LEN], fp[20];
        assert(!crypto_ed25519_public(results[i].seed, pub));
        assert(!memcmp(pub, results[i].public_key, sizeof(pub)));
        pgp_ed25519_body(pub, results[i].created, body);
        assert(!fingerprint_v4(body, sizeof(body), fp));
        assert(!memcmp(fp, results[i].fingerprint, sizeof(fp)));
        assert((fp[19] & 15) == 10);
        assert(results[i].created <= (uint64_t)after_limit + 2);
        for (size_t j = 0; j < i; ++j) {
            assert(memcmp(results[i].fingerprint, results[j].fingerprint, 20));
            assert(memcmp(results[i].seed, results[j].seed, 32) ||
                   results[i].created != results[j].created);
        }
    }
    secure_wipe(results, sizeof(results));
}

int main(void)
{
    run_search(1);
    run_search(4);
    run_fast("fast");
#ifdef GV_HAVE_METAL
    run_fast("metal");
#endif
    puts("search: single/multi-thread results independently verified");
    return 0;
}
