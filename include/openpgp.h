#ifndef GV_OPENPGP_H
#define GV_OPENPGP_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define PGP_BUFFER_MAX 16384
#define PGP_ED25519_BODY_LEN 51
typedef struct { uint8_t data[PGP_BUFFER_MAX]; size_t len; } pgp_buffer;
typedef struct {
    uint8_t seed[32], public_key[32], fingerprint[20];
    uint32_t created;
} gv_candidate;
void pgp_ed25519_body(const uint8_t pub[32], uint32_t created, uint8_t body[PGP_ED25519_BODY_LEN]);
int pgp_build_key(const gv_candidate *c, const char *uid, bool subkey, const char *passphrase,
                  pgp_buffer *public_key, pgp_buffer *secret_key);
int pgp_sign_detached(const gv_candidate *c, const uint8_t *data, size_t n, pgp_buffer *sig);
int pgp_armor(const pgp_buffer *in, bool secret, char *out, size_t cap, size_t *n);
/* Extract public packets without importing or decrypting any secret packet. */
int pgp_read_public(const char *path, pgp_buffer *out, uint8_t fingerprint[20]);
#endif
