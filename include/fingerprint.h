#ifndef GV_FINGERPRINT_H
#define GV_FINGERPRINT_H
#include <stddef.h>
#include <stdint.h>
int fingerprint_v4(const uint8_t *body, size_t n, uint8_t out[20]);
void hex_encode(const uint8_t *data, size_t n, char *out);
int hex_decode(const char *s, uint8_t *out, size_t n);
void fingerprint_keyid(const uint8_t fingerprint[20], uint8_t keyid[8]);
#endif
