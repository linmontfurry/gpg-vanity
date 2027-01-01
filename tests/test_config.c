#define _POSIX_C_SOURCE 200809L
#include "config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static int load_bytes(gv_config *config, const char *yaml, size_t len, char *err, size_t cap)
{
    char path[512];
#ifdef _WIN32
    char tmp[MAX_PATH];
    assert(GetTempPathA(sizeof(tmp), tmp));
    static unsigned seq;
    snprintf(path, sizeof(path), "%sgpg-vanity-config-%lu-%u", tmp, GetCurrentProcessId(), GetTickCount() ^ ++seq);
    FILE *fp = fopen(path, "wb");
#else
    memcpy(path, "/tmp/gpg-vanity-config-XXXXXX", sizeof("/tmp/gpg-vanity-config-XXXXXX"));
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *fp = fdopen(fd, "wb");
#endif
    assert(fp);
    assert(fwrite(yaml, 1, len, fp) == len);
    assert(fclose(fp) == 0);
    const int result = config_load_yaml(config, path, err, cap);
    assert(remove(path) == 0);
    return result;
}

static int load(gv_config *config, const char *yaml, char *err, size_t cap)
{
    return load_bytes(config, yaml, strlen(yaml), err, cap);
}

static void rejected(const char *yaml)
{
    gv_config config;
    config_defaults(&config);
    const gv_config before = config;
    char error[256];
    assert(load(&config, yaml, error, sizeof(error)) != 0);
    assert(error[0]);
    assert(!memcmp(&config, &before, sizeof(config)));
}

int main(void)
{
    gv_config config;
    config_defaults(&config);
    char error[256];
    assert(config_validate(&config, error, sizeof(error)) == 0);
    assert(config.count == 1 && config.threads == 0);
    assert(config.batch_size >= 1 && config.batch_size <= 256);
    assert(config.armor && !config.unprotected);
    assert(config.passphrase_fd == -1);
    const char *valid =
        "# Full documented configuration\r\n"
        "algorithm: ed25519\r\n"
        "uid: \"FurryStar <admin@furry.blue>\" # comment\r\n"
        "encryption_subkey: true\r\n"
        "search:\r\n"
        "  keyid_prefix: \"98aF\"\r\n"
        "  keyid_suffix: null\r\n"
        "  fingerprint_prefix: \"a0\"\r\n"
        "  fingerprint_suffix: \"FE\"\r\n"
        "  count: 3\r\n"
        "performance:\r\n"
        "  backend: cpu\r\n"
        "  threads: 4\r\n"
        "  batch_size: 128\r\n"
        "  duration: 0.2\r\n"
        "output:\r\n"
        "  directory: \"./my keys\"\r\n"
        "  armor: false\r\n";
    assert(load(&config, valid, error, sizeof(error)) == 0);
    assert(!strcmp(config.uid, "FurryStar <admin@furry.blue>"));
    assert(!strcmp(config.keyid_prefix, "98AF"));
    assert(!strcmp(config.fingerprint_prefix, "A0"));
    assert(!strcmp(config.fingerprint_suffix, "FE"));
    assert(config.count == 3 && config.threads == 4 && config.batch_size == 128);
    assert(config.duration == 0.2 && config.encryption_subkey && !config.armor);
    assert(!strcmp(config.output_dir, "./my keys"));
    assert(load(&config, "uid: 'Alice''s # key: <a@example.com>'\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.uid, "Alice's # key: <a@example.com>"));
    assert(load(&config, "uid: \"Alice \\\"signing\\\" <a@example.com>\"\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.uid, "Alice \"signing\" <a@example.com>"));
    assert(load(&config, "performance:\n  backend: fast\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.backend, "fast"));
    assert(load(&config, "performance:\n  backend: metal\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.backend, "metal"));
    assert(load(&config, "performance:\n  backend: cuda\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.backend, "cuda"));
    assert(load(&config, "performance:\n  backend: vulkan\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.backend, "vulkan"));
    assert(load(&config, "performance:\n  backend: opencl\n", error, sizeof(error)) == 0);
    assert(!strcmp(config.backend, "opencl"));

    const char *bad[] = {
        "created: 0\n", "timestamp: 0\n", "algorithm: rsa\n", "algorithm: ed25519\nalgorithm: ed25519\n",
        "uid: unquoted\n", "uid: \"bad\\nUID\"\n", "uid: [Alice]\n", "uid: &uid Alice\n",
        "uid: \"unterminated\n", "uid: 'unterminated\n", "uid: \"ok\" extra\n",
        "search:\n  count: 0\n", "search:\n  count: 10001\n", "search:\n  count: -1\n",
        "search:\n  count: 1\n  count: 2\n", "search:\n  keyid_prefix: 1234\n",
        "search:\n  keyid_prefix: \"xyz\"\n", "search:\n  keyid_prefix: \"12345678901234567\"\n",
        "search:\n  keyid_suffix: \"a\"\n  fingerprint_suffix: \"b\"\n",
        "search:\n  missing: true\n", "search:\n count: 1\n", "search:\n    count: 1\n",
        "search:\n\tcount: 1\n", "search:\n  count:\n", "search:\nsearch:\n",
        "  count: 1\n", "performance:\n  backend: hip\n",
        "performance:\n  threads: 257\n", "performance:\n  threads: -1\n",
        "performance:\n  batch_size: 0\n", "performance:\n  batch_size: 257\n",
        "performance:\n  duration: nan\n", "performance:\n  duration: inf\n",
        "performance:\n  duration: -1\n", "performance:\n  duration: 0\n",
        "output:\n  directory: \"\"\n", "output:\n  armor: yes\n", "output:\n  directory: null\n",
        "output:\n  directory: \"./x\\nmalicious\"\n", "passphrase: \"must never be configured\"\n",
        "search:\n  keyid_prefix: null\nsearch:\n  count: 1\n", "---\nuid: \"Alice\"\n"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) rejected(bad[i]);
    config_defaults(&config);
    const gv_config before = config;
    const char embedded[] = "uid: \"Alice\"\n\0timestamp: 0\n";
    assert(load_bytes(&config, embedded, sizeof(embedded) - 1, error, sizeof(error)) != 0);
    assert(!memcmp(&config, &before, sizeof(config)));
    char longline[9000];
    memset(longline, 'x', sizeof(longline));
    assert(load_bytes(&config, longline, sizeof(longline), error, sizeof(error)) != 0);
    assert(!memcmp(&config, &before, sizeof(config)));

    config.threads = 257;
    assert(config_validate(&config, error, sizeof(error)) != 0);
    config_defaults(&config);
    memset(config.keyid_prefix, 'A', sizeof(config.keyid_prefix));
    assert(config_validate(&config, error, sizeof(error)) != 0);
    puts("config: strict YAML, normalization, bounds, conflicts and transactionality passed");
    return 0;
}
