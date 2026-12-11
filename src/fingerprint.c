#include "fingerprint.h"
#include "crypto.h"
#include <string.h>
int fingerprint_v4(const uint8_t *body, size_t n, uint8_t out[20]) {
    /* OpenPGP v4 keys fit this bound; reject instead of truncating a length. */
    if (!body || n < 6 || n > 8192 || body[0] != 4) return -1;
    uint8_t preimage[8195];
    preimage[0] = 0x99; preimage[1] = (uint8_t)(n >> 8); preimage[2] = (uint8_t)n;
    memcpy(preimage + 3, body, n);
    crypto_sha1(preimage, n + 3, out);
    return 0;
}
void hex_encode(const uint8_t *data, size_t n, char *out) {
    const char *hex = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) { out[2*i] = hex[data[i] >> 4]; out[2*i+1] = hex[data[i] & 15]; }
    out[2*n] = 0;
}
static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int hex_decode(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2*n) return -1;
    for (size_t i = 0; i < n; i++) {
        int a = nibble(s[2*i]), b = nibble(s[2*i+1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}
void fingerprint_keyid(const uint8_t fingerprint[20], uint8_t keyid[8]) { memcpy(keyid, fingerprint + 12, 8); }
