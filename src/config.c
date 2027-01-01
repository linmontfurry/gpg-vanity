#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONFIG_LINE_MAX 8192

enum config_key {
    K_ALGORITHM,
    K_UID,
    K_ENCRYPTION_SUBKEY,
    K_UNPROTECTED,
    K_KEYID_PREFIX,
    K_KEYID_SUFFIX,
    K_FINGERPRINT_PREFIX,
    K_FINGERPRINT_SUFFIX,
    K_COUNT,
    K_BACKEND,
    K_THREADS,
    K_BATCH_SIZE,
    K_DURATION,
    K_DIRECTORY,
    K_ARMOR,
    K_KEY_COUNT
};

enum section { SECTION_ROOT, SECTION_SEARCH, SECTION_PERFORMANCE, SECTION_OUTPUT };

static void set_error(char *err, size_t n, unsigned line, const char *message)
{
    if (err && n) {
        if (line) (void)snprintf(err, n, "line %u: %s", line, message);
        else (void)snprintf(err, n, "%s", message);
    }
}

static char *trim(char *s)
{
    while (*s && isspace((unsigned char)*s)) ++s;
    size_t len = strlen(s);
    while (len && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    return s;
}

static int parse_quoted(const char *value, char *out, size_t cap)
{
    if (!value || !out || cap == 0 || (value[0] != '\'' && value[0] != '"')) return -1;
    const char quote = value[0];
    size_t used = 0;
    const char *p = value + 1;
    while (*p) {
        unsigned char ch = (unsigned char)*p++;
        if (ch == (unsigned char)quote) {
            if (quote == '\'' && *p == '\'') {
                ++p;
                ch = '\'';
            } else {
                while (*p && isspace((unsigned char)*p)) ++p;
                if (*p || used >= cap) return -1;
                out[used] = '\0';
                return 0;
            }
        } else if (quote == '"' && ch == '\\') {
            if (!*p) return -1;
            ch = (unsigned char)*p++;
            switch (ch) {
            case '\\': case '"': case '/': break;
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            default: return -1;
            }
        }
        if (ch == 0 || (ch < 0x20 && ch != '\n' && ch != '\r' && ch != '\t')) return -1;
        if (used + 1 >= cap) return -1;
        out[used++] = (char)ch;
    }
    return -1;
}

static int scalar_token(const char *value, char *out, size_t cap)
{
    if (!value || !*value || !out || cap == 0) return -1;
    size_t len = strlen(value);
    if (len >= cap) return -1;
    for (size_t i = 0; i < len; ++i) {
        const unsigned char ch = (unsigned char)value[i];
        if (isspace(ch) || ch == '\'' || ch == '"' || ch == '[' || ch == ']' ||
            ch == '{' || ch == '}' || ch == '&' || ch == '*' || ch == '!' ||
            ch == '|' || ch == '>' || ch == '%' || ch == '@' || ch == '`') return -1;
    }
    memcpy(out, value, len + 1);
    return 0;
}

static int parse_bool(const char *value, bool *out)
{
    if (!strcmp(value, "true")) { *out = true; return 0; }
    if (!strcmp(value, "false")) { *out = false; return 0; }
    return -1;
}

static int parse_unsigned(const char *value, unsigned long long max, unsigned long long *out)
{
    if (!value || !*value) return -1;
    for (const char *p = value; *p; ++p) if (*p < '0' || *p > '9') return -1;
    errno = 0;
    char *end = NULL;
    const unsigned long long number = strtoull(value, &end, 10);
    if (errno || !end || *end || number > max) return -1;
    *out = number;
    return 0;
}

static int parse_duration(const char *value, double *out)
{
    if (!value || !*value) return -1;
    const char *cursor = value;
    if (*cursor < '0' || *cursor > '9') return -1;
    while (*cursor >= '0' && *cursor <= '9') ++cursor;
    if (*cursor == '.') {
        ++cursor;
        if (*cursor < '0' || *cursor > '9') return -1;
        while (*cursor >= '0' && *cursor <= '9') ++cursor;
    }
    if (*cursor == 'e' || *cursor == 'E') {
        ++cursor;
        if (*cursor == '+' || *cursor == '-') ++cursor;
        if (*cursor < '0' || *cursor > '9') return -1;
        while (*cursor >= '0' && *cursor <= '9') ++cursor;
    }
    if (*cursor) return -1;
    errno = 0;
    char *end = NULL;
    const double number = strtod(value, &end);
    if (errno || !end || *end || !isfinite(number) || number <= 0.0) return -1;
    *out = number;
    return 0;
}

static int valid_hex_rule(char *s, size_t cap, size_t max_digits)
{
    const char *end = memchr(s, '\0', cap);
    if (!end) return -1;
    const size_t len = (size_t)(end - s);
    if (len > max_digits) return -1;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '*') continue;
        if (!isxdigit(ch)) return -1;
        if (ch >= 'a' && ch <= 'f') s[i] = (char)(ch - 'a' + 'A');
    }
    return 0;
}

static int copy_scalar(const char *value, char *destination, size_t capacity)
{
    char decoded[GV_PATH_MAX];
    if (capacity > sizeof(decoded) || parse_quoted(value, decoded, sizeof(decoded))) return -1;
    const size_t len = strlen(decoded);
    if (len >= capacity) return -1;
    memcpy(destination, decoded, len + 1);
    return 0;
}

void config_defaults(gv_config *c)
{
    if (!c) return;
    memset(c, 0, sizeof(*c));
    (void)snprintf(c->output_dir, sizeof(c->output_dir), "./output");
    (void)snprintf(c->backend, sizeof(c->backend), "auto");
    c->count = 1;
    c->batch_size = 32;
    c->duration = 3.0;
    c->armor = true;
    c->passphrase_fd = -1;
}

static int key_for(enum section section, const char *name, enum config_key *key)
{
    if (section == SECTION_ROOT) {
        if (!strcmp(name, "algorithm")) *key = K_ALGORITHM;
        else if (!strcmp(name, "uid")) *key = K_UID;
        else if (!strcmp(name, "encryption_subkey")) *key = K_ENCRYPTION_SUBKEY;
        else if (!strcmp(name, "unprotected")) *key = K_UNPROTECTED;
        else return -1;
    } else if (section == SECTION_SEARCH) {
        if (!strcmp(name, "keyid_prefix")) *key = K_KEYID_PREFIX;
        else if (!strcmp(name, "keyid_suffix")) *key = K_KEYID_SUFFIX;
        else if (!strcmp(name, "fingerprint_prefix")) *key = K_FINGERPRINT_PREFIX;
        else if (!strcmp(name, "fingerprint_suffix")) *key = K_FINGERPRINT_SUFFIX;
        else if (!strcmp(name, "count")) *key = K_COUNT;
        else return -1;
    } else if (section == SECTION_PERFORMANCE) {
        if (!strcmp(name, "backend")) *key = K_BACKEND;
        else if (!strcmp(name, "threads")) *key = K_THREADS;
        else if (!strcmp(name, "batch_size")) *key = K_BATCH_SIZE;
        else if (!strcmp(name, "duration")) *key = K_DURATION;
        else return -1;
    } else {
        if (!strcmp(name, "directory")) *key = K_DIRECTORY;
        else if (!strcmp(name, "armor")) *key = K_ARMOR;
        else return -1;
    }
    return 0;
}

static int assign_value(gv_config *c, enum config_key key, const char *value)
{
    char token[128];
    unsigned long long number;
    bool boolean;
    switch (key) {
    case K_ALGORITHM:
        if ((*value == '\'' || *value == '"') ? parse_quoted(value, token, sizeof(token)) :
            scalar_token(value, token, sizeof(token))) return -1;
        return !strcmp(token, "ed25519") ? 0 : -1;
    case K_UID:
        return copy_scalar(value, c->uid, sizeof(c->uid));
    case K_ENCRYPTION_SUBKEY:
        return !parse_bool(value, &boolean) ? (c->encryption_subkey = boolean, 0) : -1;
    case K_UNPROTECTED:
        return !parse_bool(value, &boolean) ? (c->unprotected = boolean, 0) : -1;
    case K_KEYID_PREFIX:
    case K_KEYID_SUFFIX:
    case K_FINGERPRINT_PREFIX:
    case K_FINGERPRINT_SUFFIX: {
        char *target = key == K_KEYID_PREFIX ? c->keyid_prefix :
                       key == K_KEYID_SUFFIX ? c->keyid_suffix :
                       key == K_FINGERPRINT_PREFIX ? c->fingerprint_prefix : c->fingerprint_suffix;
        const size_t cap = key == K_KEYID_PREFIX || key == K_KEYID_SUFFIX ?
                           sizeof(c->keyid_prefix) : sizeof(c->fingerprint_prefix);
        if (!strcmp(value, "null")) { target[0] = '\0'; return 0; }
        if (copy_scalar(value, target, cap)) return -1;
        return valid_hex_rule(target, cap, cap - 1);
    }
    case K_COUNT:
        if (scalar_token(value, token, sizeof(token)) || parse_unsigned(token, 10000, &number) || number < 1) return -1;
        c->count = (size_t)number;
        return 0;
    case K_BACKEND:
        if ((*value == '\'' || *value == '"') ? parse_quoted(value, token, sizeof(token)) :
            scalar_token(value, token, sizeof(token))) return -1;
        if (strcmp(token, "auto") && strcmp(token, "cpu") && strcmp(token, "fast") &&
            strcmp(token, "metal") && strcmp(token, "cuda") &&
            strcmp(token, "vulkan") && strcmp(token, "opencl")) return -1;
        (void)snprintf(c->backend, sizeof(c->backend), "%s", token);
        return 0;
    case K_THREADS:
        if (scalar_token(value, token, sizeof(token)) || parse_unsigned(token, 256, &number)) return -1;
        c->threads = (unsigned)number;
        return 0;
    case K_BATCH_SIZE:
        if (scalar_token(value, token, sizeof(token)) || parse_unsigned(token, 256, &number) || number < 1) return -1;
        c->batch_size = (unsigned)number;
        return 0;
    case K_DURATION:
        if (scalar_token(value, token, sizeof(token)) || parse_duration(token, &c->duration)) return -1;
        return 0;
    case K_DIRECTORY:
        if (copy_scalar(value, c->output_dir, sizeof(c->output_dir)) || !c->output_dir[0]) return -1;
        return 0;
    case K_ARMOR:
        return !parse_bool(value, &boolean) ? (c->armor = boolean, 0) : -1;
    default:
        return -1;
    }
}

static void strip_comment(char *line)
{
    char quote = 0;
    for (size_t i = 0; line[i]; ++i) {
        if (quote == '"' && line[i] == '\\' && line[i + 1]) { ++i; continue; }
        if (quote == '\'' && line[i] == '\'' && line[i + 1] == '\'') { ++i; continue; }
        if (quote) {
            if (line[i] == quote) quote = 0;
        } else if (line[i] == '\'' || line[i] == '"') {
            quote = line[i];
        } else if (line[i] == '#' && (i == 0 || isspace((unsigned char)line[i - 1]))) {
            line[i] = '\0';
            return;
        }
    }
}

/* Count actual input bytes; embedded NUL bytes must not hide trailing YAML. */
static int read_line(FILE *fp, char *line, size_t cap)
{
    size_t used = 0;
    int ch;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\0') return -2;
        if (ch == '\n') { line[used] = '\0'; return 1; }
        if (used + 1 >= cap) return -1;
        line[used++] = (char)ch;
    }
    line[used] = '\0';
    return used ? 1 : 0;
}

int config_load_yaml(gv_config *c, const char *path, char *err, size_t n)
{
    if (err && n) err[0] = '\0';
    if (!c || !path || !*path) { set_error(err, n, 0, "invalid configuration path"); return -1; }
    FILE *fp = fopen(path, "r");
    if (!fp) { set_error(err, n, 0, "cannot open configuration file"); return -1; }

    gv_config parsed = *c;
    bool seen[K_KEY_COUNT] = {false};
    bool seen_sections[4] = {false};
    enum section section = SECTION_ROOT;
    char linebuf[CONFIG_LINE_MAX];
    unsigned line_number = 0;
    int result = 0;

    int line_result;
    while ((line_result = read_line(fp, linebuf, sizeof(linebuf))) != 0) {
        ++line_number;
        if (line_result == -1) { set_error(err, n, line_number, "line is too long"); result = -1; break; }
        if (line_result == -2) { set_error(err, n, line_number, "NUL bytes are not supported"); result = -1; break; }
        size_t len = strlen(linebuf);
        if (len && linebuf[len - 1] == '\r') linebuf[--len] = '\0';
        if (memchr(linebuf, '\t', len)) { set_error(err, n, line_number, "tabs are not supported"); result = -1; break; }
        strip_comment(linebuf);
        char *content = linebuf;
        unsigned indent = 0;
        while (*content == ' ') { ++indent; ++content; }
        content = trim(content);
        if (!*content) continue;
        if (indent != 0 && indent != 2) {
            set_error(err, n, line_number, "expected root indentation or exactly two spaces"); result = -1; break;
        }
        if (indent == 0) section = SECTION_ROOT;
        if (indent == 2 && section == SECTION_ROOT) {
            set_error(err, n, line_number, "nested key without a section"); result = -1; break;
        }
        char *colon = strchr(content, ':');
        if (!colon || colon == content) { set_error(err, n, line_number, "expected key: value mapping"); result = -1; break; }
        *colon = '\0';
        char *key_name = content;
        char *value = trim(colon + 1);
        for (char *p = key_name; *p; ++p) {
            if (!(islower((unsigned char)*p) || isdigit((unsigned char)*p) || *p == '_')) {
                set_error(err, n, line_number, "invalid key name"); result = -1; break;
            }
        }
        if (result) break;

        if (indent == 0 && !*value) {
            enum section next;
            if (!strcmp(key_name, "search")) next = SECTION_SEARCH;
            else if (!strcmp(key_name, "performance")) next = SECTION_PERFORMANCE;
            else if (!strcmp(key_name, "output")) next = SECTION_OUTPUT;
            else { set_error(err, n, line_number, "unknown section"); result = -1; break; }
            if (seen_sections[next]) { set_error(err, n, line_number, "duplicate section"); result = -1; break; }
            seen_sections[next] = true;
            section = next;
            continue;
        }
        if (indent == 0 && *value) section = SECTION_ROOT;
        if (indent == 2 && !*value) { set_error(err, n, line_number, "section values must be scalars"); result = -1; break; }

        enum config_key config_key;
        if (key_for(section, key_name, &config_key)) {
            set_error(err, n, line_number, "unknown key"); result = -1; break;
        }
        if (seen[config_key]) { set_error(err, n, line_number, "duplicate key"); result = -1; break; }
        seen[config_key] = true;
        const int assigned = assign_value(&parsed, config_key, value);
        if (assigned) { set_error(err, n, line_number, "invalid value or unsupported YAML scalar"); result = -1; break; }
    }
    if (!result && ferror(fp)) { set_error(err, n, line_number, "error reading configuration file"); result = -1; }
    if (fclose(fp) && !result) { set_error(err, n, line_number, "error closing configuration file"); result = -1; }
    if (!result) result = config_validate(&parsed, err, n);
    if (!result) *c = parsed;
    return result;
}

int config_validate(gv_config *c, char *err, size_t n)
{
    if (err && n) err[0] = '\0';
    if (!c) { set_error(err, n, 0, "missing configuration"); return -1; }
    if (!memchr(c->uid, '\0', sizeof(c->uid)) ||
        !memchr(c->output_dir, '\0', sizeof(c->output_dir)) ||
        !memchr(c->backend, '\0', sizeof(c->backend))) {
        set_error(err, n, 0, "configuration string is not terminated"); return -1;
    }
    if (c->count < 1 || c->count > 10000) { set_error(err, n, 0, "count must be between 1 and 10000"); return -1; }
    if (c->threads > 256) { set_error(err, n, 0, "threads must be between 0 and 256"); return -1; }
    if (c->batch_size < 1 || c->batch_size > 256) { set_error(err, n, 0, "batch_size must be between 1 and 256"); return -1; }
    if (!isfinite(c->duration) || c->duration <= 0.0) { set_error(err, n, 0, "duration must be positive and finite"); return -1; }
    if (!c->output_dir[0]) { set_error(err, n, 0, "output directory must not be empty"); return -1; }
    if (strcmp(c->backend, "auto") && strcmp(c->backend, "cpu") && strcmp(c->backend, "fast") &&
        strcmp(c->backend, "metal") && strcmp(c->backend, "cuda") &&
        strcmp(c->backend, "vulkan") && strcmp(c->backend, "opencl")) {
        set_error(err, n, 0, "backend must be auto, cpu, fast, metal, cuda, vulkan, or opencl"); return -1;
    }
    if (c->passphrase_fd < -1) { set_error(err, n, 0, "passphrase file descriptor is invalid"); return -1; }
    for (const unsigned char *p = (const unsigned char *)c->uid; *p; ++p) {
        if (*p < 0x20 || *p == 0x7f) { set_error(err, n, 0, "UID must not contain control characters"); return -1; }
    }
    for (const unsigned char *p = (const unsigned char *)c->output_dir; *p; ++p) {
        if (*p < 0x20 || *p == 0x7f) { set_error(err, n, 0, "output directory must not contain control characters"); return -1; }
    }
    if (valid_hex_rule(c->keyid_prefix, sizeof(c->keyid_prefix), 16) ||
        valid_hex_rule(c->keyid_suffix, sizeof(c->keyid_suffix), 16) ||
        valid_hex_rule(c->fingerprint_prefix, sizeof(c->fingerprint_prefix), 40) ||
        valid_hex_rule(c->fingerprint_suffix, sizeof(c->fingerprint_suffix), 40)) {
        set_error(err, n, 0, "vanity rules must contain hexadecimal digits or * within their field lengths"); return -1;
    }

    /* Reject contradictory overlaps here so config validation is sufficient for CLI use. */
    bool seen[40] = {false};
    uint8_t bits[40] = {0};
    const char *rules[] = {c->fingerprint_prefix, c->fingerprint_suffix,
                           c->keyid_prefix, c->keyid_suffix};
    const unsigned widths[] = {40, 40, 16, 16};
    const unsigned offsets[] = {0, 0, 24, 24};
    const bool suffixes[] = {false, true, false, true};
    for (unsigned r = 0; r < 4; ++r) {
        const unsigned len = (unsigned)strlen(rules[r]);
        const unsigned start = offsets[r] + (suffixes[r] ? widths[r] - len : 0);
        for (unsigned i = 0; i < len; ++i) {
            if (rules[r][i] == '*') continue;
            const unsigned pos = start + i;
            const unsigned value = rules[r][i] <= '9' ? (unsigned)(rules[r][i] - '0') :
                                   (unsigned)(rules[r][i] - 'A' + 10);
            if (seen[pos] && bits[pos] != value) {
                set_error(err, n, 0, "vanity rules contain conflicting digits"); return -1;
            }
            seen[pos] = true;
            bits[pos] = (uint8_t)value;
        }
    }
    return 0;
}
