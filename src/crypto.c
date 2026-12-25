#include "crypto.h"
#include "platform.h"
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#ifdef GV_HAVE_SODIUM
#include <sodium.h>
#endif
#ifdef __APPLE__
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#endif

int crypto_init(void) {
#ifdef GV_HAVE_SODIUM
    if (sodium_init() < 0) return -1;
#endif
    return OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL) == 1 ? 0 : -1;
}

#ifndef GV_HAVE_SODIUM
static int public_from_seed(const char *algorithm, const uint8_t seed[32], uint8_t pub[32]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, algorithm, NULL, seed, 32);
    if (!key) return -1;
    size_t n = 32;
    int ok = EVP_PKEY_get_raw_public_key(key, pub, &n) == 1 && n == 32;
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}
#endif
int crypto_ed25519_public(const uint8_t seed[32], uint8_t pub[32]) {
#ifdef GV_HAVE_SODIUM
    unsigned char expanded[crypto_hash_sha512_BYTES];
    if (crypto_hash_sha512(expanded, seed, 32) != 0) return -1;
    expanded[0] &= 248;
    expanded[31] &= 127;
    expanded[31] |= 64;
    int rc = crypto_scalarmult_ed25519_base_noclamp(pub, expanded);
    secure_wipe(expanded, sizeof(expanded));
    return rc == 0 ? 0 : -1;
#else
    return public_from_seed("ED25519", seed, pub);
#endif
}
int crypto_x25519_public(const uint8_t secret[32], uint8_t pub[32]) {
#ifdef GV_HAVE_SODIUM
    return crypto_scalarmult_base(pub, secret) == 0 ? 0 : -1;
#else
    return public_from_seed("X25519", secret, pub);
#endif
}
int crypto_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t n, uint8_t sig[64]) {
#ifdef GV_HAVE_SODIUM
    unsigned char secret_key[crypto_sign_SECRETKEYBYTES];
    unsigned char public_key[crypto_sign_PUBLICKEYBYTES];
    unsigned long long signature_len = 0;
    int rc = crypto_sign_seed_keypair(public_key, secret_key, seed);
    if (!rc) rc = crypto_sign_detached(sig, &signature_len, msg, (unsigned long long)n, secret_key);
    secure_wipe(public_key, sizeof(public_key));
    secure_wipe(secret_key, sizeof(secret_key));
    return rc == 0 && signature_len == 64 ? 0 : -1;
#else
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t len = 64;
    int ok = key && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
             EVP_DigestSign(ctx, sig, &len, msg, n) == 1 && len == 64;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
#endif
}

void crypto_sha1(const void *data, size_t n, uint8_t out[20]) {
#ifdef __APPLE__
    CC_SHA1_CTX ctx;
    CC_SHA1_Init(&ctx);
    const uint8_t *p = data;
    while (n) {
        CC_LONG part = n > UINT_MAX ? UINT_MAX : (CC_LONG)n;
        CC_SHA1_Update(&ctx, p, part);
        p += part; n -= part;
    }
    CC_SHA1_Final(out, &ctx);
#else
    /* SHA1 is mandated by the OpenPGP v4 fingerprint format. */
    static _Thread_local EVP_MD_CTX *ctx;
    if (!ctx) ctx = EVP_MD_CTX_new();
    unsigned len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, data, n) != 1 || EVP_DigestFinal_ex(ctx, out, &len) != 1 || len != 20) abort();
#endif
}
void crypto_sha256(const void *data, size_t n, uint8_t out[32]) {
#ifdef __APPLE__
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    const uint8_t *p = data;
    while (n) {
        CC_LONG part = n > UINT_MAX ? UINT_MAX : (CC_LONG)n;
        CC_SHA256_Update(&ctx, p, part);
        p += part; n -= part;
    }
    CC_SHA256_Final(out, &ctx);
#else
    static _Thread_local EVP_MD_CTX *ctx;
    if (!ctx) ctx = EVP_MD_CTX_new();
    unsigned len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, data, n) != 1 || EVP_DigestFinal_ex(ctx, out, &len) != 1 || len != 32) abort();
#endif
}

int crypto_s2k(const char *pass, const uint8_t salt[8], uint8_t encoded_count, uint8_t key[32]) {
    size_t passlen = strlen(pass);
    if (passlen > 1024) return -1;
    uint8_t block[1032];
    memcpy(block, salt, 8);
    memcpy(block + 8, pass, passlen);
    size_t blocklen = 8 + passlen;
    size_t count = (size_t)(16 + (encoded_count & 15)) << ((encoded_count >> 4) + 6);
    if (count < blocklen) count = blocklen;
    /* Repeat a whole number of salt+passphrase blocks per provider call. */
    uint8_t repeated[16384];
    size_t chunklen = sizeof(repeated) / blocklen * blocklen;
    for (size_t i = 0; i < chunklen; i += blocklen) memcpy(repeated + i, block, blocklen);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    while (ok && count) {
        size_t part = count < chunklen ? count : chunklen;
        ok = EVP_DigestUpdate(ctx, repeated, part) == 1;
        count -= part;
    }
    unsigned n = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, key, &n) == 1 && n == 32;
    EVP_MD_CTX_free(ctx);
    secure_wipe(block, sizeof(block));
    secure_wipe(repeated, sizeof(repeated));
    return ok ? 0 : -1;
}

int crypto_aes256_cfb(const uint8_t key[32], const uint8_t iv[16], const uint8_t *in,
                      size_t n, uint8_t *out, int encrypt) {
    if (n > INT_MAX) return -1;
#ifdef __APPLE__
    CCCryptorRef ctx = NULL;
    CCCryptorStatus status = CCCryptorCreateWithMode(encrypt ? kCCEncrypt : kCCDecrypt,
        kCCModeCFB, kCCAlgorithmAES, ccNoPadding, iv, key, 32, NULL, 0, 0, 0, &ctx);
    if (status != kCCSuccess) return -1;
    size_t written = 0, tail = 0;
    status = CCCryptorUpdate(ctx, in, n, out, n, &written);
    if (status == kCCSuccess) status = CCCryptorFinal(ctx, out + written, n - written, &tail);
    CCCryptorRelease(ctx);
    return status == kCCSuccess && written + tail == n ? 0 : -1;
#else
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int wrote = 0, tail = 0;
    int ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_cfb128(), NULL, key, iv, encrypt) == 1 &&
        EVP_CipherUpdate(ctx, out, &wrote, in, (int)n) == 1 &&
        EVP_CipherFinal_ex(ctx, out + wrote, &tail) == 1 && (size_t)(wrote + tail) == n;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
#endif
}
const char *crypto_provider(void) {
#ifdef __APPLE__
    #ifdef GV_HAVE_SODIUM
    return "Security CSPRNG / CommonCrypto SHA/AES / libsodium Ed25519 / OpenSSL";
    #else
    return "Security CSPRNG / CommonCrypto SHA/AES / OpenSSL Ed25519";
    #endif
#else
    #ifdef GV_HAVE_SODIUM
    return "getrandom / libsodium Ed25519 / OpenSSL 3+";
    #else
    return "getrandom / OpenSSL 3+ EVP";
    #endif
#endif
}
