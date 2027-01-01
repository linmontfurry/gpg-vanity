#ifdef _WIN32
#include "getopt_win.h"
#include <stdio.h>
#include <string.h>

char *optarg = NULL;
int optind = 1;
int opterr = 1;
int optopt = 0;

static void report(const char *msg, const char *arg) {
    if (opterr) fprintf(stderr, "gpg-vanity: %s%s%s\n", msg, arg ? ": " : "", arg ? arg : "");
}

int getopt_long(int argc, char *const argv[], const char *optstring,
                const struct option *longopts, int *longindex) {
    (void)longindex;
    optarg = NULL;
    if (optind < 1) optind = 1;
    if (optind >= argc) return -1;
    const char *arg = argv[optind];
    if (!arg || arg[0] != '-' || arg[1] == '\0') return -1;
    if (arg[1] == '-' && arg[2] == '\0') {
        optind++;
        return -1;
    }
    if (arg[1] == '-') {
        const char *name = arg + 2;
        const char *eq = strchr(name, '=');
        size_t nlen = eq ? (size_t)(eq - name) : strlen(name);
        const struct option *match = NULL;
        for (const struct option *opt = longopts; opt && opt->name; opt++) {
            if (strlen(opt->name) == nlen && strncmp(opt->name, name, nlen) == 0) {
                match = opt;
                break;
            }
        }
        if (!match) {
            report("unrecognized option", arg);
            optind++;
            return '?';
        }
        if (match->has_arg) {
            if (eq) optarg = (char *)(eq + 1);
            else if (optind + 1 < argc) optarg = argv[++optind];
            else {
                report("option requires an argument", arg);
                optind++;
                return '?';
            }
        } else if (eq) {
            report("option does not take an argument", arg);
            optind++;
            return '?';
        }
        optind++;
        if (match->flag) {
            *match->flag = match->val;
            return 0;
        }
        return match->val;
    }
    if (arg[2] != '\0') {
        report("short option clusters are not used", arg);
        optind++;
        return '?';
    }
    char short_opt = arg[1];
    if (!optstring || !strchr(optstring, short_opt) || short_opt == ':') {
        optopt = (unsigned char)short_opt;
        report("invalid option", arg);
        optind++;
        return '?';
    }
    optind++;
    return (unsigned char)short_opt;
}
#endif
