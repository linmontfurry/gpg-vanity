#include "vanity.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* Fingerprint 0123456789ABCDEF0123456789ABCDEF01234567, key ID 89ABCDEF01234567. */
    const uint8_t fp[20] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x01,0x23,
                            0x45,0x67,0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67};
    gv_config c;
    memset(&c, 0, sizeof(c));
    gv_rules r;
    char err[128];
    assert(!rules_compile(&c, &r, err, sizeof(err)) && rules_match(&r, fp));
    assert(r.nibbles == 0);

    strcpy(c.keyid_prefix, "89a");
    assert(!rules_compile(&c, &r, err, sizeof(err)) && rules_match(&r, fp));
    assert(r.nibbles == 3 && r.mask[12] == 0xff && r.mask[13] == 0xf0);
    strcpy(c.keyid_prefix, "012");
    assert(!rules_compile(&c, &r, err, sizeof(err)) && !rules_match(&r, fp));
    strcpy(c.keyid_prefix, "89Ab");
    strcpy(c.keyid_suffix, "567");
    strcpy(c.fingerprint_prefix, "0123456789abcdef");
    strcpy(c.fingerprint_suffix, "DEF01234567");
    assert(!rules_compile(&c, &r, err, sizeof(err)) && rules_match(&r, fp));
    /* Overlaps count once: suffix covers 11 of the last 16 nibbles. */
    assert(r.nibbles == 16 + 4 + 11);
    strcpy(c.keyid_suffix, "568");
    assert(rules_compile(&c, &r, err, sizeof(err)) < 0);
    assert(strstr(err, "conflicting"));

    memset(&c, 0, sizeof(c));
    strcpy(c.fingerprint_suffix, "0123456789ABCDEF0123456789ABCDEF01234567");
    strcpy(c.keyid_prefix, "89ABCDEF01234567");
    assert(!rules_compile(&c, &r, err, sizeof(err)) && rules_match(&r, fp));
    assert(r.nibbles == 40);
    strcpy(c.keyid_prefix, "89ABCDEF01234568");
    assert(rules_compile(&c, &r, err, sizeof(err)) < 0);

    memset(&c, 0, sizeof(c));
    strcpy(c.keyid_prefix, "0x98");
    assert(rules_compile(&c, &r, err, sizeof(err)) < 0);
    memset(c.keyid_prefix, 'a', sizeof(c.keyid_prefix));
    assert(rules_compile(&c, &r, err, sizeof(err)) < 0);

    memset(&c, 0, sizeof(c));
    strcpy(c.keyid_suffix, "************");
    assert(!rules_compile(&c, &r, err, sizeof(err)));
    assert(r.nibbles == 11);
    uint8_t repeated[20];
    memcpy(repeated, fp, 20);
    memset(repeated + 14, 0x11, 6);
    assert(rules_match(&r, repeated));
    repeated[19] = 0x12;
    assert(!rules_match(&r, repeated));
    strcpy(c.fingerprint_suffix, "999999999999");
    assert(!rules_compile(&c, &r, err, sizeof(err)));
    assert(r.nibbles == 12);
    memset(repeated + 14, 0x99, 6);
    assert(rules_match(&r, repeated));
    puts("matching: passed");
    return 0;
}
