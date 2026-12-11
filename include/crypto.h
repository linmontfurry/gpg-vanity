#ifndef GV_CRYPTO_H
#define GV_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
int crypto_init(void);
int crypto_ed25519_public(const uint8_t seed[32], uint8_t pub[32]);
int crypto_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t n, uint8_t sig[64]);
int crypto_x25519_public(const uint8_t secret[32], uint8_t pub[32]);
void crypto_sha1(const void *data, size_t n, uint8_t out[20]);
void crypto_sha256(const void *data, size_t n, uint8_t out[32]);
int crypto_s2k(const char *pass, const uint8_t salt[8], uint8_t encoded_count, uint8_t key[32]);
int crypto_aes256_cfb(const uint8_t key[32], const uint8_t iv[16], const uint8_t *in, size_t n, uint8_t *out, int encrypt);
const char *crypto_provider(void);
#endif
