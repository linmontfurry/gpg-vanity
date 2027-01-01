#ifndef GV_SHA1_BLOCK_H
#define GV_SHA1_BLOCK_H
#include <stdint.h>
/* One SHA-1 block. words[] are the 16 big-endian message words. */
void sha1_block64(const uint32_t words[16], uint8_t out[20]);
/* 54-byte v4 fingerprint preimage, including the 0x99 length header. */
void sha1_54(const uint8_t data[54], uint8_t out[20]);
/* Packet words for an Ed25519 v4 public key. Word 1 is the creation time. */
void pgp_fingerprint_words(const uint8_t pub[32], uint32_t created, uint32_t words[16]);
/* Expanded schedule with word 1 forced to 0. GPU kernels XOR the timestamp's linear image onto this. */
void sha1_const_sched(const uint32_t words[16], uint32_t sched[80]);
/* Hash time_base, time_base-1, ... and append matching timestamps. */
uint32_t sha1_sweep(const uint32_t words[16], uint32_t time_base, uint32_t count,
                    const uint8_t mask[20], const uint8_t value[20], const uint8_t *star,
                    uint32_t *hit_ts, uint32_t hit_cap, uint32_t *mix);
#endif
