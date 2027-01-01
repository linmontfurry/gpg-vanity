#include "config.h"
#include "crypto.h"
#include "fingerprint.h"
#include "output.h"
#include "platform.h"
#include "vanity.h"
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include "getopt_win.h"
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <getopt.h>
#include <sys/resource.h>
#endif

static void on_signal(int signal_number) { (void)signal_number; gv_interrupted=1; }
static void usage(FILE *f) {
    fputs("gpg-vanity 0.1.0 - C17 OpenPGP v4 Ed25519 vanity keys\n\n"
        "Usage:\n"
        "  gpg-vanity generate --uid 'Name <email>' [rules] [options]\n"
        "  gpg-vanity benchmark [--threads N] [--duration SECONDS]\n"
        "  gpg-vanity devices\n"
        "  gpg-vanity verify KEY.asc\n\n"
        "Rules (combined with AND, hexadecimal, case insensitive):\n"
        "  --keyid-prefix HEX          --keyid-suffix HEX\n"
        "  --fingerprint-prefix HEX    --fingerprint-suffix HEX\n"
        "  Quote * in the shell. Every * in the rules must be the same digit,\n"
        "  so --keyid-suffix '************' matches 111111111111 or 222222222222.\n\n"
        "Options:\n"
        "  --algorithm ed25519         --config FILE.yaml\n"
        "  --count N                   --threads N (0 = automatic)\n"
        "  --backend auto|cpu|fast|metal|cuda|vulkan|opencl\n"
        "  --output DIR                --encryption-subkey\n"
        "  --passphrase-fd FD          --unprotected (explicit plaintext export)\n"
        "  --no-armor                  --quiet\n\n"
        "By default, prompts twice on the terminal for an export passphrase.\n"
        "A passphrase file descriptor supplies one line; never pass it in argv.\n"
        "Every result is independently checked by GnuPG before export.\n",f);
}
static int set_string(char *dst,size_t cap,const char *src) {
    if(strlen(src)>=cap)return -1;memcpy(dst,src,strlen(src)+1);return 0;
}
static int parse_unsigned(const char *s,unsigned long long min,unsigned long long max,unsigned long long *v) {
    if(!s||!*s||*s=='-'||*s=='+')return -1;
    errno=0;char *end=NULL;unsigned long long n=strtoull(s,&end,10);
    if(errno||*end||n<min||n>max)return -1;*v=n;return 0;
}
static int parse_options(int argc,char **argv,gv_config *c) {
    enum {OPT_KP=256,OPT_KS,OPT_FP,OPT_FS,OPT_UID,OPT_COUNT,OPT_THREADS,OPT_CONFIG,OPT_ALGO,
          OPT_BACKEND,OPT_OUTPUT,OPT_BATCH,OPT_DURATION,OPT_SUB,OPT_PASS,OPT_UNPROTECTED,OPT_NO_ARMOR,OPT_QUIET};
    static const struct option opts[]={
        {"keyid-prefix",1,NULL,OPT_KP},{"keyid-suffix",1,NULL,OPT_KS},
        {"fingerprint-prefix",1,NULL,OPT_FP},{"fingerprint-suffix",1,NULL,OPT_FS},
        {"uid",1,NULL,OPT_UID},{"count",1,NULL,OPT_COUNT},{"threads",1,NULL,OPT_THREADS},
        {"config",1,NULL,OPT_CONFIG},{"algorithm",1,NULL,OPT_ALGO},{"backend",1,NULL,OPT_BACKEND},
        {"output",1,NULL,OPT_OUTPUT},{"batch-size",1,NULL,OPT_BATCH},{"duration",1,NULL,OPT_DURATION},
        {"encryption-subkey",0,NULL,OPT_SUB},{"passphrase-fd",1,NULL,OPT_PASS},
        {"unprotected",0,NULL,OPT_UNPROTECTED},{"no-armor",0,NULL,OPT_NO_ARMOR},
        {"quiet",0,NULL,OPT_QUIET},{"help",0,NULL,'h'},{NULL,0,NULL,0}};
    /* Configuration is loaded before all overrides, regardless of argument order. */
    const char *config_file=NULL;
    optind=2;int o;char error[256];
    while((o=getopt_long(argc,argv,"h",opts,NULL))!=-1) {
        if(o==OPT_CONFIG){if(config_file){fputs("only one --config is allowed\n",stderr);return -1;}config_file=optarg;}
        else if(o=='?')return -1;
        else if(o=='h'){usage(stdout);return 1;}
    }
    if(config_file&&config_load_yaml(c,config_file,error,sizeof(error))){fprintf(stderr,"%s\n",error);return -1;}
#ifdef __APPLE__
    optreset=1;
#endif
    optind=2;
    while((o=getopt_long(argc,argv,"h",opts,NULL))!=-1) {
        unsigned long long v=0;int bad=0;
        switch(o) {
        case OPT_CONFIG:break;
        case OPT_KP:bad=set_string(c->keyid_prefix,sizeof(c->keyid_prefix),optarg);break;
        case OPT_KS:bad=set_string(c->keyid_suffix,sizeof(c->keyid_suffix),optarg);break;
        case OPT_FP:bad=set_string(c->fingerprint_prefix,sizeof(c->fingerprint_prefix),optarg);break;
        case OPT_FS:bad=set_string(c->fingerprint_suffix,sizeof(c->fingerprint_suffix),optarg);break;
        case OPT_UID:bad=set_string(c->uid,sizeof(c->uid),optarg);break;
        case OPT_OUTPUT:bad=set_string(c->output_dir,sizeof(c->output_dir),optarg);break;
        case OPT_BACKEND:bad=set_string(c->backend,sizeof(c->backend),optarg);break;
        case OPT_ALGO:bad=strcmp(optarg,"ed25519");break;
        case OPT_COUNT:bad=parse_unsigned(optarg,1,10000,&v);c->count=(size_t)v;break;
        case OPT_THREADS:bad=parse_unsigned(optarg,0,256,&v);c->threads=(unsigned)v;break;
        case OPT_BATCH:bad=parse_unsigned(optarg,1,256,&v);c->batch_size=(unsigned)v;break;
        case OPT_PASS:bad=parse_unsigned(optarg,0,INT_MAX,&v);c->passphrase_fd=(int)v;break;
        case OPT_DURATION:{char *end;errno=0;c->duration=strtod(optarg,&end);bad=errno||!*optarg||*end||!isfinite(c->duration)||c->duration<0.1||c->duration>3600;break;}
        case OPT_SUB:c->encryption_subkey=true;break;
        case OPT_UNPROTECTED:c->unprotected=true;break;
        case OPT_NO_ARMOR:c->armor=false;break;
        case OPT_QUIET:c->quiet=true;break;
        default:return -1;
        }
        if(bad){fprintf(stderr,"invalid value for option near '%s'\n",argv[optind-1]);return -1;}
    }
    if(optind!=argc){fprintf(stderr,"unexpected argument: %s\n",argv[optind]);return -1;}
    if(config_validate(c,error,sizeof(error))){fprintf(stderr,"%s\n",error);return -1;}
    return 0;
}
static int benchmark(gv_config *c) {
    printf("Provider: %s\nBackend: %s\nThreads: %u  batch: %u  duration: %.1fs\n",crypto_provider(),
        c->backend,c->threads?c->threads:platform_cpu_count(),c->batch_size,c->duration);
    gv_stats stats;
    int rc=vanity_search(c,NULL,&stats,true);
    if(rc)return rc==1?130:1;
    const int sweep=c->backend[0] && strcmp(c->backend,"cpu");
    printf("Candidates: %llu\nElapsed: %.6f s\nRate: %.0f %s\n",(unsigned long long)stats.attempts,
        stats.elapsed,stats.elapsed>0?(double)stats.attempts/stats.elapsed:0,
        sweep?"trials/s":"keys/s");
    /* Public synthetic input: same 54-byte shape as a real fingerprint. */
    uint8_t data[54]={0x99,0,51},digest[20];uint64_t iterations=0;
    double start=platform_monotonic();
    do{for(unsigned i=0;i<10000;i++){data[53]=(uint8_t)i;crypto_sha1(data,sizeof(data),digest);}iterations+=10000;}
    while(!gv_interrupted&&platform_monotonic()-start<0.3);
    printf("SHA-1 only: %.0f hashes/s (not candidate throughput)\n",(double)iterations/(platform_monotonic()-start));
    /* Cloning a 3-byte prefix cannot avoid any SHA-1 compression round. Measure it. */
    EVP_MD_CTX *prefix=EVP_MD_CTX_new(),*ctx=EVP_MD_CTX_new();
    if(!prefix||!ctx||EVP_DigestInit_ex(prefix,EVP_sha1(),NULL)!=1||EVP_DigestUpdate(prefix,data,3)!=1){EVP_MD_CTX_free(prefix);EVP_MD_CTX_free(ctx);return 1;}
    iterations=0;start=platform_monotonic();
    do{for(unsigned i=0;i<10000;i++){unsigned n=0;data[53]=(uint8_t)i;
        if(EVP_MD_CTX_copy_ex(ctx,prefix)!=1||EVP_DigestUpdate(ctx,data+3,51)!=1||EVP_DigestFinal_ex(ctx,digest,&n)!=1){EVP_MD_CTX_free(prefix);EVP_MD_CTX_free(ctx);return 1;}}
        iterations+=10000;
    }while(!gv_interrupted&&platform_monotonic()-start<0.3);
    printf("EVP cloned-prefix SHA-1: %.0f hashes/s\n",(double)iterations/(platform_monotonic()-start));
    EVP_MD_CTX_free(prefix);EVP_MD_CTX_free(ctx);
    return gv_interrupted?130:0;
}
int main(int argc,char **argv) {
#ifndef _WIN32
    /* Do not permit accidental core dumps of key/passphrase buffers. */
    struct rlimit no_core={0,0};(void)setrlimit(RLIMIT_CORE,&no_core);
#endif
    if(argc<2){usage(stderr);return 2;}
    if(!strcmp(argv[1],"--help")||!strcmp(argv[1],"help")){usage(stdout);return 0;}
    if(!strcmp(argv[1],"--version")){puts("gpg-vanity 0.1.0");return 0;}
    if(crypto_init()){fputs("cannot initialize cryptographic provider\n",stderr);return 1;}
#ifdef _WIN32
    signal(SIGINT,on_signal);signal(SIGTERM,on_signal);
#else
    struct sigaction sa;memset(&sa,0,sizeof(sa));sa.sa_handler=on_signal;sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL);sigaction(SIGTERM,&sa,NULL);
    /* Broken child pipes are handled as normal write errors. */
    struct sigaction ignore;memset(&ignore,0,sizeof(ignore));ignore.sa_handler=SIG_IGN;sigaction(SIGPIPE,&ignore,NULL);
#endif
    if(!strcmp(argv[1],"devices")){if(argc!=2)return 2;platform_devices();printf("Provider: %s\n",crypto_provider());return 0;}
    if(!strcmp(argv[1],"verify")){if(argc!=3){usage(stderr);return 2;}return output_verify_file(argv[2])?1:0;}
    bool bench=!strcmp(argv[1],"benchmark");
    if(!bench&&strcmp(argv[1],"generate")){usage(stderr);return 2;}
    gv_config config;config_defaults(&config);int parsed=parse_options(argc,argv,&config);
    if(parsed)return parsed>0?0:2;
    if(bench)return benchmark(&config);
    if(!*config.uid){fputs("generate requires --uid or uid in YAML\n",stderr);return 2;}
    gv_rules rules;char error[256];if(rules_compile(&config,&rules,error,sizeof(error))){fprintf(stderr,"%s\n",error);return 2;}
    if(!config.quiet){double expected=pow(16.0,rules.nibbles);fprintf(stderr,"Constraints: %u distinct hex digits; expected %.3g candidates per hit\n",rules.nibbles,expected);}
    char passphrase[1025]={0};
    if(!config.unprotected&&read_passphrase(config.passphrase_fd,passphrase,sizeof(passphrase))){fputs("cannot read a nonempty export passphrase\n",stderr);secure_wipe(passphrase,sizeof(passphrase));return 1;}
    if(config.passphrase_fd>=0) {
#ifdef _WIN32
        intptr_t osf=_get_osfhandle(config.passphrase_fd);
        if(osf==-1||!SetHandleInformation((HANDLE)osf,HANDLE_FLAG_INHERIT,0)){
            secure_wipe(passphrase,sizeof(passphrase));return 1;
        }
#else
        int flags=fcntl(config.passphrase_fd,F_GETFD);
        if(flags<0||fcntl(config.passphrase_fd,F_SETFD,flags|FD_CLOEXEC)<0){
            secure_wipe(passphrase,sizeof(passphrase));return 1;
        }
#endif
    }
    gv_candidate *results=calloc(config.count,sizeof(*results));
    if(!results){secure_wipe(passphrase,sizeof(passphrase));return 1;}
    gv_stats stats;int rc=vanity_search(&config,results,&stats,false);
    if(rc>=0&&!gv_interrupted) {
        for(size_t i=0;i<stats.found;i++) {
            if(output_key(&config,&results[i],config.unprotected?NULL:passphrase)){rc=-1;break;}
            secure_wipe(&results[i],sizeof(results[i]));
        }
    }
    secure_wipe(results,config.count*sizeof(*results));free(results);secure_wipe(passphrase,sizeof(passphrase));
    return gv_interrupted?130:rc<0?1:0;
}
