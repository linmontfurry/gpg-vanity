#include "vanity.h"
#include "crypto.h"
#include "gpu_search.h"
#include "platform.h"
#include "sha1_block.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SWEEP_CHUNK 8192u
#define GPU_CHUNK (1u << 24)

typedef struct {
    const gv_config *config;
    gv_rules rules;
    gv_candidate *results;
    atomic_uint_fast64_t attempts;
    atomic_uint_fast32_t mix;
    atomic_bool stop, failed;
    pthread_mutex_t hit_mutex;
    size_t found;
    bool benchmark;
} sweep_state;

typedef struct {
    sweep_state *state;
    gv_gpu_kind kind;
    int device;
} sweep_arg;

static void fail_sweep(sweep_state *state) {
    atomic_store_explicit(&state->failed, true, memory_order_relaxed);
    atomic_store_explicit(&state->stop, true, memory_order_relaxed);
}

static int stopped(const sweep_state *state) {
    return gv_interrupted || atomic_load_explicit(&state->stop, memory_order_relaxed);
}

static int load_key(uint8_t seed[32], uint8_t pub[32], uint32_t words[16], uint32_t *time_base) {
    if (platform_random(seed, 32) || crypto_ed25519_public(seed, pub)) return -1;
    time_t now = time(NULL);
    if (now <= 0 || (uint64_t)now > UINT32_MAX) return -1;
    *time_base = (uint32_t)now;
    pgp_fingerprint_words(pub, *time_base, words);
    return 0;
}

static void accept_hit(sweep_state *state, const uint8_t seed[32], const uint8_t pub[32],
                       const uint32_t words[16], uint32_t created) {
    if (state->benchmark) return;
    uint32_t block[16];
    uint8_t fingerprint[20];
    memcpy(block, words, sizeof(block));
    block[1] = created;
    sha1_block64(block, fingerprint);
    if (!rules_match(&state->rules, fingerprint)) return;
    pthread_mutex_lock(&state->hit_mutex);
    if (state->found < state->config->count && !atomic_load_explicit(&state->stop, memory_order_relaxed)) {
        gv_candidate *hit = &state->results[state->found];
        memcpy(hit->seed, seed, 32);
        memcpy(hit->public_key, pub, 32);
        memcpy(hit->fingerprint, fingerprint, 20);
        hit->created = created;
        state->found++;
        if (state->found == state->config->count)
            atomic_store_explicit(&state->stop, true, memory_order_relaxed);
    }
    pthread_mutex_unlock(&state->hit_mutex);
}

static void *sweep_worker(void *arg) {
    sweep_arg *job = arg;
    sweep_state *state = job->state;
    platform_tune_worker();
    uint8_t seed[32] = {0}, pub[32] = {0};
    uint32_t words[16];
    const uint32_t chunk = job->kind == GV_GPU_NONE ? SWEEP_CHUNK : GPU_CHUNK;
    while (!stopped(state)) {
        uint32_t time_base = 0;
        if (load_key(seed, pub, words, &time_base)) {
            fail_sweep(state);
            break;
        }
        uint64_t span = (uint64_t)time_base + 1;
        uint64_t done = 0;
        while (done < span && !stopped(state)) {
            uint32_t n = chunk;
            if ((uint64_t)n > span - done) n = (uint32_t)(span - done);
            uint32_t base = time_base - (uint32_t)done;
            uint32_t hits[32];
            uint32_t nh = 0, mix = 0;
            if (job->kind != GV_GPU_NONE) {
                uint32_t cap = state->benchmark ? 0u : 32u;
                if (gpu_sweep(job->kind, job->device, words, base, n, state->rules.mask,
                              state->rules.value, hits, cap, &nh, &mix)) {
                    fail_sweep(state);
                    break;
                }
            } else {
                nh = sha1_sweep(words, base, n, state->rules.mask, state->rules.value, hits, 32, &mix);
            }
            atomic_fetch_xor_explicit(&state->mix, mix, memory_order_relaxed);
            atomic_fetch_add_explicit(&state->attempts, n, memory_order_relaxed);
            for (uint32_t i = 0; i < nh && !stopped(state); ++i)
                accept_hit(state, seed, pub, words, hits[i]);
            done += n;
        }
        secure_wipe(seed, sizeof(seed));
    }
    secure_wipe(seed, sizeof(seed));
    secure_wipe(pub, sizeof(pub));
    return NULL;
}

int vanity_search_sweep(const gv_config *c, gv_candidate *results, gv_stats *stats, bool benchmark) {
    memset(stats, 0, sizeof(*stats));
    if (!c) return -1;
    int gpu_only = !strcmp(c->backend, "metal") || !strcmp(c->backend, "cuda") ||
        !strcmp(c->backend, "vulkan") || !strcmp(c->backend, "opencl");
    int want_gpu = gpu_only || !strcmp(c->backend, "auto");
    if (!want_gpu && strcmp(c->backend, "fast")) {
        fprintf(stderr, "unknown search backend\n");
        return -1;
    }
    unsigned threads = c->threads ? c->threads : platform_cpu_count();
    if (!threads) threads = 1;
    if (threads > 256 || c->batch_size < 1 || c->batch_size > 256 ||
        (!benchmark && (!results || !c->count))) {
        fprintf(stderr, "invalid search parameters\n");
        return -1;
    }
    if (crypto_init()) {
        fprintf(stderr, "cannot initialize cryptographic provider\n");
        return -1;
    }
    gv_gpu_kind kind = GV_GPU_NONE;
    int devices = 0;
    char gpu_error[256] = {0};
    if (want_gpu) kind = gpu_select(c->backend, &devices, gpu_error, sizeof(gpu_error));
    if (gpu_only && kind == GV_GPU_NONE) {
        fprintf(stderr, "%s\n", gpu_error[0] ? gpu_error : "GPU search is unavailable");
        return -1;
    }
    /* On this M2, adding the CPU sweep beside Metal did not raise the total rate. */
    unsigned gpu_workers = kind == GV_GPU_NONE ? 0u : (unsigned)devices;
    if (c->threads && gpu_workers > c->threads) gpu_workers = c->threads;
    unsigned cpu_workers = kind == GV_GPU_NONE ? threads : 0u;

    sweep_state state;
    memset(&state, 0, sizeof(state));
    state.config = c;
    state.results = results;
    state.benchmark = benchmark;
    atomic_init(&state.attempts, 0);
    atomic_init(&state.mix, 0);
    atomic_init(&state.stop, false);
    atomic_init(&state.failed, false);
    char error[128];
    if (rules_compile(c, &state.rules, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        return -1;
    }
    if (pthread_mutex_init(&state.hit_mutex, NULL)) return -1;

    unsigned workers = cpu_workers + gpu_workers;
    if (!workers) {
        fprintf(stderr, "no search workers\n");
        pthread_mutex_destroy(&state.hit_mutex);
        return -1;
    }
    pthread_t *ids = calloc(workers, sizeof(*ids));
    sweep_arg *args = calloc(workers, sizeof(*args));
    if (!ids || !args) {
        free(ids);
        free(args);
        pthread_mutex_destroy(&state.hit_mutex);
        return -1;
    }
    const double start = platform_monotonic();
    const double duration = c->duration > 0.0 ? c->duration : 3.0;
    unsigned started = 0;
    for (; started < workers; ++started) {
        args[started].state = &state;
        args[started].kind = started < gpu_workers ? kind : GV_GPU_NONE;
        args[started].device = started < gpu_workers ? (int)started : 0;
        const int rc = pthread_create(&ids[started], NULL, sweep_worker, &args[started]);
        if (rc) {
            fprintf(stderr, "pthread_create: %s\n", strerror(rc));
            fail_sweep(&state);
            break;
        }
    }
    while (!atomic_load_explicit(&state.stop, memory_order_relaxed)) {
        const double now = platform_monotonic();
        if (!isfinite(now) || now < start) {
            fail_sweep(&state);
            break;
        }
        if (gv_interrupted || (benchmark && now - start >= duration)) {
            atomic_store_explicit(&state.stop, true, memory_order_relaxed);
            break;
        }
        if (!c->quiet) {
            const uint64_t attempts = atomic_load_explicit(&state.attempts, memory_order_relaxed);
            pthread_mutex_lock(&state.hit_mutex);
            const size_t found = state.found;
            pthread_mutex_unlock(&state.hit_mutex);
            const double elapsed = now - start;
            const double rate = elapsed > 0.001 ? (double)attempts / elapsed : 0.0;
            fprintf(stderr, "\r%llu trials  %.0f/s  found %zu/%zu  %s",
                    (unsigned long long)attempts, rate, found,
                    benchmark ? (size_t)0 : c->count,
                    gpu_kind_name(kind));
            fflush(stderr);
        }
        struct timespec delay = {0, 25000000};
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
    /* Keep every digest live. A link-time optimizer otherwise deletes the sweep
       when a benchmark mask matches nothing the caller inspects. */
    static volatile uint32_t mix_keep;
    mix_keep = atomic_load_explicit(&state.mix, memory_order_relaxed);
    stats->elapsed = platform_monotonic() - start;
    if (!c->quiet) {
        const double rate = stats->elapsed > 0.0 ? (double)stats->attempts / stats->elapsed : 0.0;
        fprintf(stderr, "\r%llu trials  %.0f/s  found %zu/%zu  %s\n",
                (unsigned long long)stats->attempts, rate, stats->found,
                benchmark ? (size_t)0 : c->count,
                gpu_kind_name(kind));
    }
    if (mix_keep == 0xFFFFFFFFu) fprintf(stderr, "mix %08x\n", mix_keep);
    free(ids);
    free(args);
    pthread_mutex_destroy(&state.hit_mutex);
    return failed ? -1 : gv_interrupted ? 1 : 0;
}
