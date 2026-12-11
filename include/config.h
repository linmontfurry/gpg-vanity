#ifndef GV_CONFIG_H
#define GV_CONFIG_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define GV_UID_MAX 1024
#define GV_PATH_MAX 4096
typedef struct {
    char uid[GV_UID_MAX + 1];
    char keyid_prefix[17], keyid_suffix[17];
    char fingerprint_prefix[41], fingerprint_suffix[41];
    char output_dir[GV_PATH_MAX];
    char backend[16];
    unsigned threads;
    size_t count;
    unsigned batch_size;
    double duration;
    bool armor, encryption_subkey, unprotected, quiet;
    int passphrase_fd;
} gv_config;
void config_defaults(gv_config *c);
int config_load_yaml(gv_config *c, const char *path, char *err, size_t n);
int config_validate(gv_config *c, char *err, size_t n);
#endif
