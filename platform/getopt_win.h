#ifndef GV_GETOPT_WIN_H
#define GV_GETOPT_WIN_H
#ifdef _WIN32
struct option {
    const char *name;
    int has_arg;
    int *flag;
    int val;
};
extern char *optarg;
extern int optind, opterr, optopt;
int getopt_long(int argc, char *const argv[], const char *optstring,
                const struct option *longopts, int *longindex);
#endif
#endif
