#define _POSIX_C_SOURCE 200809L
#include "crypto.h"
#include "fingerprint.h"
#include "openpgp.h"
#include "platform.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static void crypto_vectors(void)
{
    /* NIST SP 800-38A Appendix F.3.17, CFB128-AES256, segment 1.
       https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf */
    uint8_t key[32], iv[16], plain[16], cipher[16], expected[16], decrypted[16];
    assert(hex_decode("603DEB1015CA71BE2B73AEF0857D7781"
                      "1F352C073B6108D72D9810A30914DFF4", key, 32) == 0);
    assert(hex_decode("000102030405060708090A0B0C0D0E0F", iv, 16) == 0);
    assert(hex_decode("6BC1BEE22E409F96E93D7E117393172A", plain, 16) == 0);
    assert(hex_decode("DC7E84BFDA79164B7ECD8486985D3860", expected, 16) == 0);
    assert(crypto_aes256_cfb(key, iv, plain, sizeof(plain), cipher, 1) == 0);
    assert(memcmp(cipher, expected, sizeof(cipher)) == 0);
    assert(crypto_aes256_cfb(key, iv, cipher, sizeof(cipher), decrypted, 0) == 0);
    assert(memcmp(decrypted, plain, sizeof(plain)) == 0);

    /* Independently materialize the full S2K octet stream once, then hash it.
       Encoded count 0x00 means 1024 octets, not 1024 hash iterations. */
    const uint8_t salt[8] = {0,1,2,3,4,5,6,7};
    const char pass[] = "OpenPGP";
    uint8_t octets[1024], reference[32], actual[32];
    for (size_t i = 0; i < sizeof(octets); ++i) {
        size_t pos = i % (8 + sizeof(pass) - 1);
        octets[i] = pos < 8 ? salt[pos] : (uint8_t)pass[pos - 8];
    }
    crypto_sha256(octets, sizeof(octets), reference);
    assert(crypto_s2k(pass, salt, 0x00, actual) == 0);
    assert(memcmp(reference, actual, sizeof(actual)) == 0);
    secure_wipe(octets, sizeof(octets)); secure_wipe(key, sizeof(key));
    secure_wipe(reference, sizeof(reference)); secure_wipe(actual, sizeof(actual));
}

static size_t packet_header(const uint8_t *p, size_t left, unsigned *tag, size_t *body)
{
    assert(left >= 2 && (p[0] & 0x80));
    if (p[0] & 0x40) {
        *tag = p[0] & 0x3f;
        unsigned x = p[1];
        if (x < 192) { *body = x; return 2; }
        if (x < 224) { assert(left >= 3); *body = ((size_t)(x - 192) << 8) + p[2] + 192; return 3; }
        assert(x == 255 && left >= 6);
        *body = (size_t)p[2] << 24 | (size_t)p[3] << 16 | (size_t)p[4] << 8 | p[5];
        return 6;
    }
    *tag = (p[0] >> 2) & 15;
    unsigned width = 1U << (p[0] & 3);
    assert((p[0] & 3) != 3 && left >= 1 + width);
    size_t length = 0;
    for (unsigned i = 0; i < width; ++i) length = (length << 8) | p[1 + i];
    *body = length;
    return 1 + width;
}

static void candidate_from_seed(gv_candidate *c, const uint8_t seed[32], uint32_t created)
{
    memset(c, 0, sizeof(*c));
    memcpy(c->seed, seed, 32);
    assert(crypto_ed25519_public(seed, c->public_key) == 0);
    c->created = created;
    uint8_t body[PGP_ED25519_BODY_LEN];
    pgp_ed25519_body(c->public_key, created, body);
    assert(fingerprint_v4(body, sizeof(body), c->fingerprint) == 0);
}

static void inspect_secret_packet(const uint8_t *packet, size_t n, unsigned expected_tag,
                                  const char *passphrase, bool expect_subkey)
{
    unsigned tag; size_t body_len;
    size_t header_len = packet_header(packet, n, &tag, &body_len);
    assert(tag == expected_tag && header_len + body_len == n && body_len >= 52);
    const uint8_t *b = packet + header_len;
    size_t public_len;
    assert(b[0] == 4 && (b[5] == 22 || b[5] == 18));
    size_t at = 7 + b[6];
    size_t bits = (size_t)b[at] << 8 | b[at + 1]; at += 2;
    at += (bits + 7) / 8;
    if (b[5] == 18) { size_t k = b[at++]; at += k; }
    public_len = at;
    assert(public_len < body_len);
    if (!passphrase) {
        assert(b[at++] == 0);
        size_t mpi_begin = at;
        bits = (size_t)b[at] << 8 | b[at + 1]; at += 2;
        size_t bytes = (bits + 7) / 8;
        assert(bytes <= body_len - at - 2);
        at += bytes;
        unsigned sum = 0;
        for (size_t i = mpi_begin; i < at; ++i) sum += b[i];
        assert(at + 2 == body_len);
        assert(((sum & 0xffffU) == ((unsigned)b[at] << 8 | b[at + 1])));
        if (!expect_subkey) {
            /* A seed with 31 leading zero octets is represented as a 1-bit MPI. */
            assert(bits == 1 && bytes == 1 && b[at - 1] == 1);
        }
        return;
    }

    assert(body_len - at >= 30 && b[at++] == 254);
    assert(b[at++] == 9); /* AES-256, SHA-1 protected checksum. */
    assert(b[at++] == 3 && b[at++] == 8); /* Iterated salted S2K, SHA-256. */
    uint8_t salt[8], iv[16], key[32];
    memcpy(salt, b + at, 8); at += 8;
    uint8_t count = b[at++];
    memcpy(iv, b + at, 16); at += 16;
    size_t encrypted_len = body_len - at;
    assert(encrypted_len >= 22 && encrypted_len <= 54);
    uint8_t clear[54];
    assert(crypto_s2k(passphrase, salt, count, key) == 0);
    assert(crypto_aes256_cfb(key, iv, b + at, encrypted_len, clear, 0) == 0);
    uint8_t digest[20];
    crypto_sha1(clear, encrypted_len - 20, digest);
    assert(memcmp(digest, clear + encrypted_len - 20, 20) == 0);
    size_t secret_len = encrypted_len - 20;
    bits = (size_t)clear[0] << 8 | clear[1];
    size_t secret_bytes = (bits + 7) / 8;
    assert(secret_bytes + 2 == secret_len);
    assert(secret_bytes <= 32);
    secure_wipe(clear, sizeof(clear)); secure_wipe(key, sizeof(key)); secure_wipe(digest, sizeof(digest));
}

static size_t find_packet(const pgp_buffer *stream, size_t *position, unsigned wanted)
{
    size_t pos = *position;
    while (pos < stream->len) {
        unsigned tag; size_t body_len;
        size_t header_len = packet_header(stream->data + pos, stream->len - pos, &tag, &body_len);
        assert(header_len + body_len <= stream->len - pos);
        if (tag == wanted) { *position = pos; return header_len + body_len; }
        pos += header_len + body_len;
    }
    return 0;
}

static void write_temp(char path[512], const void *data, size_t len) {
#ifdef _WIN32
    char tmp[MAX_PATH];
    assert(GetTempPathA(sizeof(tmp), tmp));
    static unsigned seq;
    snprintf(path, 512, "%sgpg-vanity-openpgp-%lu-%u", tmp, GetCurrentProcessId(), GetTickCount() ^ ++seq);
    FILE *f = fopen(path, "wb");
#else
    /* mkstemp replaces the X's, so each call needs a fresh template. */
    memcpy(path, "/tmp/gpg-vanity-openpgp-test-XXXXXX", sizeof("/tmp/gpg-vanity-openpgp-test-XXXXXX"));
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "wb");
#endif
    assert(f != NULL);
    assert(fwrite(data, 1, len, f) == len);
    assert(fclose(f) == 0);
}

static void armor_and_readback(const pgp_buffer *public_key, const uint8_t expected_fp[20])
{
    char armor[30000]; size_t armor_len;
    assert(pgp_armor(public_key, false, armor, sizeof(armor), &armor_len) == 0);
    assert(armor_len < sizeof(armor));
    char path[512];
    write_temp(path, armor, armor_len);
    pgp_buffer extracted;
    uint8_t fp[20];
    assert(pgp_read_public(path, &extracted, fp) == 0);
    assert(memcmp(fp, expected_fp, 20) == 0);
    assert(extracted.len == public_key->len);
    assert(memcmp(extracted.data, public_key->data, extracted.len) == 0);
    assert(remove(path) == 0);

    /* CRC corruption and malformed/truncated armor must fail closed. */
    armor[armor_len / 2] = armor[armor_len / 2] == 'A' ? 'B' : 'A';
    write_temp(path, armor, armor_len);
    assert(pgp_read_public(path, &extracted, fp) != 0);
    assert(remove(path) == 0);

    assert(pgp_armor(public_key, false, armor, sizeof(armor), &armor_len) == 0);
    char *footer = strstr(armor, "-----END PGP PUBLIC KEY BLOCK-----");
    assert(footer != NULL);
    const char mismatched_footer[] = "-----END PGP PRIVATE KEY BLOCK-----";
    memcpy(footer, mismatched_footer, sizeof(mismatched_footer) - 1);
    footer[sizeof(mismatched_footer) - 1] = '\n';
    ++armor_len;
    write_temp(path, armor, armor_len);
    assert(pgp_read_public(path, &extracted, fp) != 0);
    assert(remove(path) == 0);

    write_temp(path, public_key->data, 1); /* Packet header without length. */
    assert(pgp_read_public(path, &extracted, fp) != 0);
    assert(remove(path) == 0);
}

int main(void)
{
    assert(crypto_init() == 0);
    crypto_vectors();
    /* Choose a 32-byte seed whose big-endian MPI begins with 31 zero octets. */
    uint8_t seed[32] = {0}; seed[31] = 1;
    gv_candidate c;
    candidate_from_seed(&c, seed, 0x53f35f0bU);
    pgp_buffer public_key, secret_key;
    assert(pgp_build_key(&c, "Vanity Test <test@example.invalid>", false, NULL,
                         &public_key, &secret_key) == 0);
    size_t pos = 0, len = find_packet(&secret_key, &pos, 5);
    assert(len != 0);
    inspect_secret_packet(secret_key.data + pos, len, 5, NULL, false);
    armor_and_readback(&public_key, c.fingerprint);
    secure_wipe(&secret_key, sizeof(secret_key));

    /* Protect primary and independently generated Curve25519 subkey in memory. */
    const uint8_t *test_seed = (const uint8_t[]){
        0x1a,0x8b,0x1f,0xf0,0x5d,0xed,0x48,0xe1,0x8b,0xf5,0x01,0x66,0xc6,0x64,0xab,0x02,
        0x3e,0xa7,0x00,0x03,0xd7,0x8d,0x9e,0x41,0xf5,0x75,0x8a,0x91,0xd8,0x50,0xf8,0xd2};
    candidate_from_seed(&c, test_seed, 0x53f35f0bU);
    assert(pgp_build_key(&c, "Protected <test@example.invalid>", true, "test passphrase",
                         &public_key, &secret_key) == 0);
    pos = 0; len = find_packet(&secret_key, &pos, 5); assert(len != 0);
    inspect_secret_packet(secret_key.data + pos, len, 5, "test passphrase", false);
    pos += len; len = find_packet(&secret_key, &pos, 7); assert(len != 0);
    inspect_secret_packet(secret_key.data + pos, len, 7, "test passphrase", true);

    /* Empty passphrases and corrupted candidate metadata are rejected. */
    assert(pgp_build_key(&c, "x", false, "", &public_key, &secret_key) != 0);
    gv_candidate bad = c; bad.fingerprint[0] ^= 1;
    assert(pgp_build_key(&bad, "x", false, NULL, &public_key, &secret_key) != 0);

    secure_wipe(&bad, sizeof(bad)); secure_wipe(&c, sizeof(c));
    secure_wipe(&public_key, sizeof(public_key)); secure_wipe(&secret_key, sizeof(secret_key));
    puts("OpenPGP packet construction, secret MPI/S2K protection, armor parser: passed");
    return 0;
}
