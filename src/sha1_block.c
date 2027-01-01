#include "sha1_block.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) && defined(__aarch64__)
#include <arm_neon.h>
#define GV_SHA1_ARM 1
#endif
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>
#define GV_SHA1_NI 1
#endif

static uint32_t rotl(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }
static void iv(uint32_t state[5]);

static void sha1_scalar(uint32_t state[5], const uint32_t block[16]) {
    uint32_t w[16];
    memcpy(w, block, sizeof(w));
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (unsigned i = 0; i < 80; ++i) {
        if (i >= 16) {
            uint32_t x = w[(i - 3) & 15] ^ w[(i - 8) & 15] ^ w[(i - 14) & 15] ^ w[i & 15];
            w[i & 15] = rotl(x, 1);
        }
        uint32_t f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        uint32_t t = rotl(a, 5) + f + e + k + w[i & 15];
        e = d; d = c; c = rotl(b, 30); b = a; a = t;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

#ifdef GV_SHA1_ARM
/* Apple Silicon SHA-1 instructions. Checked against the scalar compression. */
static void sha1_arm(uint32_t state[5], const uint32_t block[16]) {
    uint32x4_t abcd = vld1q_u32(state);
    uint32_t e0 = state[4];
    uint32x4_t m0 = vld1q_u32(block + 0);
    uint32x4_t m1 = vld1q_u32(block + 4);
    uint32x4_t m2 = vld1q_u32(block + 8);
    uint32x4_t m3 = vld1q_u32(block + 12);
    uint32x4_t saved = abcd;
    uint32_t e_saved = e0;
    const uint32x4_t k0 = vdupq_n_u32(0x5A827999u);
    const uint32x4_t k1 = vdupq_n_u32(0x6ED9EBA1u);
    const uint32x4_t k2 = vdupq_n_u32(0x8F1BBCDCu);
    const uint32x4_t k3 = vdupq_n_u32(0xCA62C1D6u);
    uint32_t e1;
#define GV_SHA1_R(FUNC, MSG, K, A, B, C) do { \
        e1 = vsha1h_u32(vgetq_lane_u32(abcd, 0)); \
        abcd = FUNC(abcd, e0, vaddq_u32(MSG, K)); \
        MSG = vsha1su1q_u32(vsha1su0q_u32(MSG, A, B), C); \
        e0 = e1; \
    } while (0)
    GV_SHA1_R(vsha1cq_u32, m0, k0, m1, m2, m3);
    GV_SHA1_R(vsha1cq_u32, m1, k0, m2, m3, m0);
    GV_SHA1_R(vsha1cq_u32, m2, k0, m3, m0, m1);
    GV_SHA1_R(vsha1cq_u32, m3, k0, m0, m1, m2);
    GV_SHA1_R(vsha1cq_u32, m0, k0, m1, m2, m3);
    GV_SHA1_R(vsha1pq_u32, m1, k1, m2, m3, m0);
    GV_SHA1_R(vsha1pq_u32, m2, k1, m3, m0, m1);
    GV_SHA1_R(vsha1pq_u32, m3, k1, m0, m1, m2);
    GV_SHA1_R(vsha1pq_u32, m0, k1, m1, m2, m3);
    GV_SHA1_R(vsha1pq_u32, m1, k1, m2, m3, m0);
    GV_SHA1_R(vsha1mq_u32, m2, k2, m3, m0, m1);
    GV_SHA1_R(vsha1mq_u32, m3, k2, m0, m1, m2);
    GV_SHA1_R(vsha1mq_u32, m0, k2, m1, m2, m3);
    GV_SHA1_R(vsha1mq_u32, m1, k2, m2, m3, m0);
    GV_SHA1_R(vsha1mq_u32, m2, k2, m3, m0, m1);
    GV_SHA1_R(vsha1pq_u32, m3, k3, m0, m1, m2);
    GV_SHA1_R(vsha1pq_u32, m0, k3, m1, m2, m3);
    GV_SHA1_R(vsha1pq_u32, m1, k3, m2, m3, m0);
    GV_SHA1_R(vsha1pq_u32, m2, k3, m3, m0, m1);
    e1 = vsha1h_u32(vgetq_lane_u32(abcd, 0));
    abcd = vsha1pq_u32(abcd, e0, vaddq_u32(m3, k3));
    e0 = e1;
#undef GV_SHA1_R
    e0 += e_saved;
    abcd = vaddq_u32(abcd, saved);
    vst1q_u32(state, abcd);
    state[4] = e0;
}
#endif

#ifdef GV_SHA1_NI
__attribute__((target("sha,sse4.1")))
static void sha1_ni(uint32_t state[5], const uint32_t block[16]) {
    __m128i abcd = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)state), 0x1B);
    __m128i e0 = _mm_set_epi32(state[4], 0, 0, 0);
    __m128i msg0 = _mm_set_epi32(block[0], block[1], block[2], block[3]);
    __m128i msg1 = _mm_set_epi32(block[4], block[5], block[6], block[7]);
    __m128i msg2 = _mm_set_epi32(block[8], block[9], block[10], block[11]);
    __m128i msg3 = _mm_set_epi32(block[12], block[13], block[14], block[15]);
    __m128i abcd_save = abcd, e_save = e0, e1;
    e0 = _mm_add_epi32(e0, msg0);
    e1 = abcd;
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);
    e1 = _mm_sha1nexte_epu32(e1, msg1);
    msg0 = _mm_xor_si128(msg0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    e0 = _mm_sha1nexte_epu32(e0, msg2);
    msg1 = _mm_xor_si128(msg1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    msg2 = _mm_sha1msg1_epu32(msg2, msg3);
    e1 = _mm_sha1nexte_epu32(e1, msg3);
    msg2 = _mm_xor_si128(msg2, msg0);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);
    msg3 = _mm_sha1msg1_epu32(msg3, msg0);
    e0 = _mm_sha1nexte_epu32(e0, msg0);
    msg3 = _mm_xor_si128(msg3, msg1);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
    msg3 = _mm_sha1msg2_epu32(msg3, msg2);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);
    e1 = _mm_sha1nexte_epu32(e1, msg1);
    msg0 = _mm_xor_si128(msg0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    e0 = _mm_sha1nexte_epu32(e0, msg2);
    msg1 = _mm_xor_si128(msg1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    msg2 = _mm_sha1msg1_epu32(msg2, msg3);
    e1 = _mm_sha1nexte_epu32(e1, msg3);
    msg2 = _mm_xor_si128(msg2, msg0);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);
    msg3 = _mm_sha1msg1_epu32(msg3, msg0);
    e0 = _mm_sha1nexte_epu32(e0, msg0);
    msg3 = _mm_xor_si128(msg3, msg1);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
    msg3 = _mm_sha1msg2_epu32(msg3, msg2);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);
    e1 = _mm_sha1nexte_epu32(e1, msg1);
    msg0 = _mm_xor_si128(msg0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    e0 = _mm_sha1nexte_epu32(e0, msg2);
    msg1 = _mm_xor_si128(msg1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    msg2 = _mm_sha1msg1_epu32(msg2, msg3);
    e1 = _mm_sha1nexte_epu32(e1, msg3);
    msg2 = _mm_xor_si128(msg2, msg0);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);
    msg3 = _mm_sha1msg1_epu32(msg3, msg0);
    e0 = _mm_sha1nexte_epu32(e0, msg0);
    msg3 = _mm_xor_si128(msg3, msg1);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
    msg3 = _mm_sha1msg2_epu32(msg3, msg2);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);
    e1 = _mm_sha1nexte_epu32(e1, msg1);
    msg0 = _mm_xor_si128(msg0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    e0 = _mm_sha1nexte_epu32(e0, msg2);
    msg1 = _mm_xor_si128(msg1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    msg2 = _mm_sha1msg1_epu32(msg2, msg3);
    e1 = _mm_sha1nexte_epu32(e1, msg3);
    msg2 = _mm_xor_si128(msg2, msg0);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);
    msg3 = _mm_sha1msg1_epu32(msg3, msg0);
    e0 = _mm_sha1nexte_epu32(e0, msg0);
    msg3 = _mm_xor_si128(msg3, msg1);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
    msg3 = _mm_sha1msg2_epu32(msg3, msg2);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);
    e1 = _mm_sha1nexte_epu32(e1, msg1);
    msg0 = _mm_xor_si128(msg0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    e0 = _mm_sha1nexte_epu32(e0, msg2);
    msg1 = _mm_xor_si128(msg1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    e1 = _mm_sha1nexte_epu32(e1, msg3);
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
    e0 = _mm_sha1nexte_epu32(e0, e_save);
    abcd = _mm_add_epi32(abcd, abcd_save);
    abcd = _mm_shuffle_epi32(abcd, 0x1B);
    _mm_storeu_si128((__m128i *)state, abcd);
    state[4] = (uint32_t)_mm_extract_epi32(e0, 3);
#undef NI4
}
static int sha1_ni_enabled(void) {
    static atomic_int state = 0;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&state, &expected, 1)) {
        while (atomic_load(&state) < 2) { }
        return atomic_load(&state) == 3;
    }
    int ok = 0;
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    /* Leaf 7, EBX bit 29. Clang rejects the "sha" feature string. */
    int has_sha = __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx & (1u << 29)) != 0;
    if (has_sha) {
        uint32_t block[16] = {0x99003304u, 0x53f35f0bu, 0x16092b06u, 0x010401dau};
        uint32_t a[5], b[5];
        iv(a); iv(b);
        sha1_scalar(a, block);
        sha1_ni(b, block);
        ok = memcmp(a, b, sizeof(a)) == 0;
    }
    atomic_store(&state, ok ? 3 : 2);
    return ok;
}
#endif

static void sha1_compress(uint32_t state[5], const uint32_t block[16]) {
#ifdef GV_SHA1_ARM
    sha1_arm(state, block);
#elif defined(GV_SHA1_NI)
    if (sha1_ni_enabled()) sha1_ni(state, block);
    else sha1_scalar(state, block);
#else
    sha1_scalar(state, block);
#endif
}

static void store_words(const uint32_t state[5], uint8_t out[20]) {
    for (int i = 0; i < 5; ++i) {
        out[4 * i] = (uint8_t)(state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(state[i] >> 8);
        out[4 * i + 3] = (uint8_t)state[i];
    }
}

static void iv(uint32_t state[5]) {
    state[0] = 0x67452301u;
    state[1] = 0xEFCDAB89u;
    state[2] = 0x98BADCFEu;
    state[3] = 0x10325476u;
    state[4] = 0xC3D2E1F0u;
}

static void sha1_check_arm(void) {
#ifdef GV_SHA1_ARM
    static atomic_int state = 0;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&state, &expected, 1)) {
        while (atomic_load(&state) != 2) { }
        return;
    }
    uint32_t block[16] = {0x99003304u, 0x53f35f0bu, 0x16092b06u, 0x010401dau};
    uint32_t a[5], b[5];
    iv(a); iv(b);
    sha1_scalar(a, block);
    sha1_arm(b, block);
    if (memcmp(a, b, sizeof(a))) abort();
    atomic_store(&state, 2);
#else
    (void)0;
#endif
}

void sha1_block64(const uint32_t words[16], uint8_t out[20]) {
    sha1_check_arm();
    uint32_t state[5];
    iv(state);
    sha1_compress(state, words);
    store_words(state, out);
}

static void pack_block(const uint8_t raw[64], uint32_t words[16]) {
    for (int i = 0; i < 16; ++i) {
        words[i] = ((uint32_t)raw[4 * i] << 24) | ((uint32_t)raw[4 * i + 1] << 16) |
                   ((uint32_t)raw[4 * i + 2] << 8) | raw[4 * i + 3];
    }
}

void sha1_54(const uint8_t data[54], uint8_t out[20]) {
    uint8_t raw[64];
    uint32_t words[16];
    memcpy(raw, data, 54);
    raw[54] = 0x80;
    memset(raw + 55, 0, 9);
    raw[62] = 0x01;
    raw[63] = 0xb0; /* 54 * 8 = 432 */
    pack_block(raw, words);
    sha1_block64(words, out);
}

void sha1_const_sched(const uint32_t words[16], uint32_t sched[80]) {
    memcpy(sched, words, 16 * sizeof(uint32_t));
    sched[1] = 0;
    for (int i = 16; i < 80; ++i) {
        uint32_t x = sched[i - 3] ^ sched[i - 8] ^ sched[i - 14] ^ sched[i - 16];
        sched[i] = (x << 1) | (x >> 31);
    }
}

void pgp_fingerprint_words(const uint8_t pub[32], uint32_t created, uint32_t words[16]) {
    static const uint8_t params[14] = {22, 9, 0x2b, 6, 1, 4, 1, 0xda, 0x47, 0x0f, 1, 1, 7, 0x40};
    uint8_t raw[64];
    memset(raw, 0, sizeof(raw));
    raw[0] = 0x99;
    raw[2] = 51;
    raw[3] = 4;
    raw[4] = (uint8_t)(created >> 24);
    raw[5] = (uint8_t)(created >> 16);
    raw[6] = (uint8_t)(created >> 8);
    raw[7] = (uint8_t)created;
    memcpy(raw + 8, params, sizeof(params));
    memcpy(raw + 22, pub, 32);
    raw[54] = 0x80;
    raw[62] = 0x01;
    raw[63] = 0xb0;
    pack_block(raw, words);
}

static void pack5(const uint8_t in[20], uint32_t out[5]) {
    for (int i = 0; i < 5; ++i) {
        out[i] = ((uint32_t)in[4 * i] << 24) | ((uint32_t)in[4 * i + 1] << 16) |
                 ((uint32_t)in[4 * i + 2] << 8) | in[4 * i + 3];
    }
}

static int repeat_words(const uint32_t state[5], const uint32_t star[5]) {
    int have = 0;
    uint32_t digit = 0;
    for (int w = 0; w < 5; ++w) {
        if (!star[w]) continue;
        for (unsigned n = 0; n < 8; ++n) {
            unsigned shift = 28u - 4u * n;
            uint32_t bit = 0xFu << shift;
            if (!(star[w] & bit)) continue;
            uint32_t d = (state[w] >> shift) & 0xFu;
            if (!have) {
                digit = d;
                have = 1;
            } else if (d != digit) return 0;
        }
    }
    return 1;
}

uint32_t sha1_sweep(const uint32_t words[16], uint32_t time_base, uint32_t count,
                    const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                    uint32_t *hit_ts, uint32_t hit_cap, uint32_t *mix) {
    static const uint8_t no_star[20];
    if (!star) star = no_star;
    sha1_check_arm();
    uint32_t block[16], maskw[5], valuew[5], starw[5], folded = 0;
    memcpy(block, words, sizeof(block));
    pack5(mask, maskw);
    pack5(value, valuew);
    pack5(star, starw);
    uint32_t found = 0;
    for (uint32_t i = 0; i < count; ++i) {
        block[1] = time_base - i;
        uint32_t state[5];
        iv(state);
        sha1_compress(state, block);
        folded ^= state[0];
        int ok = repeat_words(state, starw);
        for (int k = 0; k < 5; ++k) ok &= (state[k] & maskw[k]) == valuew[k];
        if (ok && hit_cap && found < hit_cap) hit_ts[found++] = block[1];
    }
    if (mix) *mix = folded;
    return found;
}
