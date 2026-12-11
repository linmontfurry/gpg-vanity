#ifndef GV_OUTPUT_H
#define GV_OUTPUT_H
#include "config.h"
#include "openpgp.h"
int output_key(const gv_config *config, const gv_candidate *candidate, const char *passphrase);
int gpg_verify_public(const pgp_buffer *public_key, const uint8_t expected[20],
                      const pgp_buffer *proof, const uint8_t *message, size_t message_len);
int output_verify_file(const char *path);
int read_passphrase(int fd, char *out, size_t cap);
#endif
