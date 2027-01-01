#include "crypto.h"
#include "fingerprint.h"
#include "openpgp.h"
#include "platform.h"
#include "sha1_block.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void from_hex(const char *text, uint8_t *out, size_t bytes)
{
    assert(hex_decode(text, out, bytes) == 0);
}

int main(void)
{
    uint8_t digest[20], expected[20], body[PGP_ED25519_BODY_LEN], pub[32], seed[32];

    from_hex("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", expected, 20);
    crypto_sha1(NULL, 0, digest);
    assert(memcmp(digest, expected, 20) == 0);
    from_hex("A9993E364706816ABA3E25717850C26C9CD0D89D", expected, 20);
    crypto_sha1("abc", 3, digest);
    assert(memcmp(digest, expected, 20) == 0);

    /* SHA-1 million-a vector catches streaming/update-boundary mistakes. */
    uint8_t *million = malloc(1000000);
    assert(million != NULL);
    memset(million, 'a', 1000000);
    from_hex("34AA973CD4C4DAA4F61EEB2BDBAD27316534016F", expected, 20);
    crypto_sha1(million, 1000000, digest);
    assert(memcmp(digest, expected, 20) == 0);
    free(million);

    /* RFC 9580 Appendix A.1 v4 Ed25519Legacy key packet test vector. */
    from_hex("3F098994BDD916ED4053197934E4A87C80733A1280D62F8010992E43EE3B2406", pub, 32);
    pgp_ed25519_body(pub, 0x53f35f0bU, body);
    from_hex("C959BDBAFA32A2F89A153B678CFDE12197965A9A", expected, 20);
    assert(fingerprint_v4(body, sizeof(body), digest) == 0);
    assert(memcmp(digest, expected, 20) == 0);
    uint32_t words[16];
    pgp_fingerprint_words(pub, 0x53f35f0bU, words);
    sha1_block64(words, digest);
    assert(memcmp(digest, expected, 20) == 0);
    uint8_t preimage[54];
    preimage[0] = 0x99; preimage[1] = 0; preimage[2] = 51;
    memcpy(preimage + 3, body, 51);
    sha1_54(preimage, digest);
    assert(memcmp(digest, expected, 20) == 0);
    uint8_t full[20];
    memset(full, 0xff, sizeof(full));
    uint32_t hits[4];
    uint32_t sched[80];
    sha1_const_sched(words, sched);
    assert(sched[0] == words[0] && sched[1] == 0 && sched[2] == words[2]);
    uint32_t w16 = ((words[13] ^ words[8] ^ words[2] ^ words[0]) << 1) |
                   ((words[13] ^ words[8] ^ words[2] ^ words[0]) >> 31);
    assert(sched[16] == w16);
    uint32_t found = sha1_sweep(words, 0x53f35f0bU + 40u, 80, full, expected, NULL, hits, 4, NULL);
    assert(found == 1 && hits[0] == 0x53f35f0bU);
    uint8_t keyid[8];
    fingerprint_keyid(digest, keyid);
    assert(memcmp(keyid, expected + 12, 8) == 0);

    /* The same RFC example binds the seed to the published point. */
    from_hex("1A8B1FF05DED48E18BF50166C664AB023EA70003D78D9E41F5758A91D850F8D2", seed, 32);
    uint8_t derived[32];
    assert(crypto_ed25519_public(seed, derived) == 0);
    assert(memcmp(derived, pub, 32) == 0);

    /* RFC 9580 Appendix A.2 Ed25519 signature vector (digest is signed as message). */
    uint8_t sig_digest[32], signature[64], sig_expected[64];
    from_hex("F6220A3F757814F4C2176FFBB68B00249CD4CCDC059C4B34AD871F30B1740280", sig_digest, 32);
    from_hex("56F90CCA98E2102637BD983FDB16C131DFD27ED82BF4DDE5606E0D756AED3366"
             "D09C4FA11527F038E0F57F2201D82F2EA2C9033265FA6CEB489E854BAE61B404",
             sig_expected, 64);
    assert(crypto_ed25519_sign(seed, sig_digest, sizeof(sig_digest), signature) == 0);
    assert(memcmp(signature, sig_expected, sizeof(signature)) == 0);

    /* Sanity and failure behavior only; this does not attempt to test entropy. */
    uint8_t random_a[64], random_b[64];
    assert(platform_random(random_a, sizeof(random_a)) == 0);
    assert(platform_random(random_b, sizeof(random_b)) == 0);
    assert(memcmp(random_a, random_b, sizeof(random_a)) != 0);
    assert(platform_random(NULL, 1) != 0);

    secure_wipe(seed, sizeof(seed));
    secure_wipe(derived, sizeof(derived));
    secure_wipe(signature, sizeof(signature));
    secure_wipe(random_a, sizeof(random_a));
    secure_wipe(random_b, sizeof(random_b));
    puts("fingerprint, SHA-1, Ed25519 vectors, and CSPRNG sanity: passed");
    return 0;
}
