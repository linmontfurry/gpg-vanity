#ifndef _WIN32
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "output.h"
#include "fingerprint.h"
#include "platform.h"
#include "vanity.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* Only public material, detached signatures, and their messages enter this
 * subprocess. No secret key is imported into a temporary GnuPG home. */
static int run_gpg(const char *home, const char *const *extra,
                   const void *input, size_t input_len, char *output, size_t cap) {
    int in[2]={-1,-1}, out[2]={-1,-1};
    if (!cap || gv_interrupted || pipe(in) || pipe(out)) goto failed;
    for (unsigned i=0;i<2;i++) {
        if (fcntl(in[i],F_SETFD,FD_CLOEXEC)<0 || fcntl(out[i],F_SETFD,FD_CLOEXEC)<0) goto failed;
    }
    pid_t pid=fork();
    if (pid<0) goto failed;
    if (!pid) {
        if (dup2(in[0],STDIN_FILENO)<0 || dup2(out[1],STDOUT_FILENO)<0) _exit(126);
        int nullfd=open("/dev/null",O_WRONLY);
        if (nullfd<0 || dup2(nullfd,STDERR_FILENO)<0) _exit(126);
        if(nullfd>2)close(nullfd);
        for(unsigned i=0;i<2;i++){if(in[i]>2)close(in[i]);if(out[i]>2)close(out[i]);}
        for(int fd=0;fd<3;fd++)if(fcntl(fd,F_SETFD,0)<0)_exit(126);
        const char *argv[48]={"gpg","--no-options","--homedir",home,"--batch","--no-tty",
            "--no-autostart","--no-auto-check-trustdb","--no-auto-key-retrieve",
            "--no-auto-key-import","--auto-key-locate","clear"};
        size_t n=12;
        for(size_t i=0;extra[i]&&n+1<sizeof(argv)/sizeof(argv[0]);i++)argv[n++]=extra[i];
        argv[n]=NULL;
        execvp(argv[0],(char *const *)argv);_exit(127);
    }
    close(in[0]);in[0]=-1;close(out[1]);out[1]=-1;
    if(fcntl(in[1],F_SETFL,O_NONBLOCK)<0||fcntl(out[0],F_SETFL,O_NONBLOCK)<0) {
        kill(pid,SIGKILL);waitpid(pid,NULL,0);goto failed;
    }
    /* Avoid a process-wide SIGPIPE disposition change. Block it only in this
     * calling thread, consume only a signal generated here, then restore. */
    sigset_t block,old,pending;sigemptyset(&block);sigaddset(&block,SIGPIPE);
    if(sigprocmask(SIG_BLOCK,&block,&old)) {kill(pid,SIGKILL);waitpid(pid,NULL,0);goto failed;}
    sigpending(&pending);int had_pipe=sigismember(&pending,SIGPIPE);
    size_t sent=0,used=0;int bad=0,eof=0;
    double deadline=platform_monotonic()+60.0;
    while(!eof) {
        if(gv_interrupted){bad=1;break;}
        if(in[1]>=0&&sent==input_len){close(in[1]);in[1]=-1;}
        struct pollfd fds[2]={{out[0],POLLIN,0},{in[1],POLLOUT,0}};
        int ready=poll(fds,2,250);
        if(ready<0&&errno==EINTR){if(gv_interrupted){bad=1;break;}continue;}
        if(ready<0||platform_monotonic()>deadline){bad=1;break;}
        if(fds[1].revents&POLLOUT) {
            ssize_t n=write(in[1],(const unsigned char*)input+sent,input_len-sent);
            if(n>0)sent+=(size_t)n;
            else if(n<0&&errno!=EAGAIN&&errno!=EINTR){bad=1;break;}
        }
        if(fds[1].revents&(POLLERR|POLLHUP|POLLNVAL)){bad=1;break;}
        if(fds[0].revents&(POLLIN|POLLHUP|POLLERR)) {
            char buf[4096];ssize_t n=read(out[0],buf,sizeof(buf));
            if(n>0){if((size_t)n>=cap-used){bad=1;break;}memcpy(output+used,buf,(size_t)n);used+=(size_t)n;}
            else if(!n)eof=1;
            else if(errno!=EAGAIN&&errno!=EINTR){bad=1;break;}
        }
    }
    if(in[1]>=0){close(in[1]);in[1]=-1;}close(out[0]);out[0]=-1;
    if(!had_pipe){sigpending(&pending);if(sigismember(&pending,SIGPIPE)){int caught;(void)sigwait(&block,&caught);}}
    sigprocmask(SIG_SETMASK,&old,NULL);
    output[used]=0;
    int status=0;pid_t waited;
    /* A child can close stdout before it exits. Keep the same deadline while
     * reaping, so EOF cannot turn a bounded verification into an endless wait. */
    for(;;) {
        waited=waitpid(pid,&status,WNOHANG);
        if(waited==pid)break;
        if(waited<0&&errno!=EINTR){bad=1;break;}
        if(bad||gv_interrupted||platform_monotonic()>deadline) {
            bad=1;(void)kill(pid,SIGKILL);
            do{waited=waitpid(pid,&status,0);}while(waited<0&&errno==EINTR);
            break;
        }
        (void)poll(NULL,0,25);
    }
    return !bad&&!gv_interrupted&&sent==input_len&&waited==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0?0:-1;
failed:
    for(unsigned i=0;i<2;i++){if(in[i]>=0)close(in[i]);if(out[i]>=0)close(out[i]);}
    return -1;
}

static int write_all(int fd,const void *data,size_t n) {
    const uint8_t *p=data;
    while(n){ssize_t done=write(fd,p,n);if(done<0){if(errno==EINTR)continue;return -1;}if(!done)return -1;p+=done;n-=(size_t)done;}
    return 0;
}
static int public_file(const char *path,const void *p,size_t n) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,p,n);if(close(fd))rc=-1;return rc;
}
/* The newly created home is never exposed to child programs that import secret
 * keys; a bounded descriptor-based cleanup does not follow symbolic links. */
static void remove_home_at(int dirfd,unsigned depth) {
    if(depth>8)return;
    int copy=dup(dirfd);if(copy<0)return;DIR *dir=fdopendir(copy);if(!dir){close(copy);return;}
    struct dirent *e;
    while((e=readdir(dir))) {
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        struct stat st;if(fstatat(dirfd,e->d_name,&st,AT_SYMLINK_NOFOLLOW))continue;
        if(S_ISDIR(st.st_mode)) {
            int child=openat(dirfd,e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if(child>=0){remove_home_at(child,depth+1);close(child);unlinkat(dirfd,e->d_name,AT_REMOVEDIR);}
        }else unlinkat(dirfd,e->d_name,0);
    }
    closedir(dir);
}
static void remove_home(const char *home) {
    int fd=open(home,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd>=0){remove_home_at(fd,0);close(fd);rmdir(home);}
}
static size_t fields(char *line,char **out,size_t cap) {
    size_t n=0;if(cap)out[n++]=line;
    for(char *p=line;*p;p++)if(*p==':'){*p=0;if(n<cap)out[n++]=p+1;}
    return n;
}
typedef struct { unsigned uids,subs,certs,bindings; } key_shape;
static int public_shape(const pgp_buffer *key,key_shape *shape) {
    size_t at=0;unsigned primaries=0;memset(shape,0,sizeof(*shape));
    while(at<key->len) {
        if(key->len-at<2||(key->data[at]&0xc0)!=0xc0)return -1;
        unsigned tag=key->data[at++]&63;size_t n=key->data[at++];
        if(n>=192&&n<224){if(at==key->len)return -1;n=((n-192)<<8)+key->data[at++]+192;}
        else if(n==255){if(key->len-at<4)return -1;n=(size_t)key->data[at]<<24|(size_t)key->data[at+1]<<16|(size_t)key->data[at+2]<<8|key->data[at+3];at+=4;}
        else if(n>=224)return -1;
        if(n>key->len-at)return -1;
        if(tag==6){if(primaries++||at!=2)return -1;}
        else if(!primaries)return -1;
        else if(tag==13)shape->uids++;
        else if(tag==14)shape->subs++;
        else if(tag==2){if(n<2||key->data[at]!=4)return -1;if(key->data[at+1]==0x13)shape->certs++;else if(key->data[at+1]==0x18)shape->bindings++;else return -1;}
        else return -1;
        at+=n;
    }
    return primaries==1&&shape->uids&&shape->certs==shape->uids&&shape->bindings==shape->subs?0:-1;
}
static int check_listing(char *listing,const char fp[41],const key_shape *shape) {
    unsigned primary=0,uids=0,subs=0,certs=0,bindings=0;int first_fp=0;
    char *save=NULL;
    for(char *line=strtok_r(listing,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        char *f[32];size_t n=fields(line,f,32);
        if(!strcmp(f[0],"pub")) {
            if(n<12||++primary!=1||strpbrk(f[1],"ired")||!strchr(f[11],'s'))return -1;
        }else if(!strcmp(f[0],"fpr")&&!first_fp){if(n<10||strcmp(f[9],fp))return -1;first_fp=1;}
        else if(!strcmp(f[0],"uid")){if(n<10||strpbrk(f[1],"ired"))return -1;uids++;}
        else if(!strcmp(f[0],"sub")){if(n<12||strpbrk(f[1],"ired"))return -1;subs++;}
        else if(!strcmp(f[0],"sig")) {
            if(n<13||strcmp(f[1],"!")||strcmp(f[12],fp))return -1;
            if(!strncmp(f[10],"13",2))certs++;
            else if(!strncmp(f[10],"18",2))bindings++;
            else return -1;
        }
    }
    return primary==1&&first_fp&&uids==shape->uids&&subs==shape->subs&&certs==shape->certs&&bindings==shape->bindings?0:-1;
}
int gpg_verify_public(const pgp_buffer *public_key,const uint8_t expected[20],
                       const pgp_buffer *proof,const uint8_t *message,size_t message_len) {
    char home[]="/tmp/gpg-vanity-verify-XXXXXX",reply[65536],fp[41];
    char sigpath[256],messagepath[256];int rc=-1;
    if(!public_key||!public_key->len||public_key->len>PGP_BUFFER_MAX||!expected||
       ((proof==NULL)!=(message==NULL))|| (proof&&(!proof->len||proof->len>PGP_BUFFER_MAX)))return -1;
    key_shape shape;if(public_shape(public_key,&shape))return -1;
    if(!mkdtemp(home))return -1;
    hex_encode(expected,20,fp);
    const char *import[]={"--status-fd","1","--import",NULL};
    if(run_gpg(home,import,public_key->data,public_key->len,reply,sizeof(reply)))goto done;
    char marker[80];snprintf(marker,sizeof(marker),"[GNUPG:] IMPORT_OK 1 %s",fp);
    if(!strstr(reply,marker))goto done;
    const char *check[]={"--with-colons","--fixed-list-mode","--with-fingerprint",
        "--no-sig-cache","--check-sigs",fp,NULL};
    if(run_gpg(home,check,NULL,0,reply,sizeof(reply))||check_listing(reply,fp,&shape))goto done;
    if(proof) {
        snprintf(sigpath,sizeof(sigpath),"%s/proof.sig",home);
        snprintf(messagepath,sizeof(messagepath),"%s/proof.message",home);
        if(public_file(sigpath,proof->data,proof->len)||public_file(messagepath,message,message_len))goto done;
        const char *verify[]={"--status-fd","1","--verify",sigpath,messagepath,NULL};
        if(run_gpg(home,verify,NULL,0,reply,sizeof(reply)))goto done;
        snprintf(marker,sizeof(marker),"[GNUPG:] VALIDSIG %s ",fp);
        if(!strstr(reply,marker))goto done;
    }
    rc=0;
done:
    remove_home(home);return rc;
}

int output_key(const gv_config *config,const gv_candidate *candidate,const char *passphrase) {
    pgp_buffer pub={.len=0},secret={.len=0},proof={.len=0};
    char pubarmor[24000],secretarmor[24000],fp[41],pubname[64],secretname[64];
    size_t publen=0,secretlen=0;int rc=-1,dirfd=-1,pubfd=-1,secretfd=-1;
    int made_pub=0,made_secret=0;struct stat pub_created={0},secret_created={0};
    const uint8_t message[]="gpg-vanity independent secret possession proof v1\n";
    if(!config||!candidate||(!config->unprotected&&(!passphrase||!*passphrase))||
       pgp_build_key(candidate,config->uid,config->encryption_subkey,passphrase,&pub,&secret)||
       pgp_sign_detached(candidate,message,sizeof(message)-1,&proof))goto done;
    if(gpg_verify_public(&pub,candidate->fingerprint,&proof,message,sizeof(message)-1)) {
        fputs("GnuPG public import, self-signature, or possession proof failed; key not exported\n",stderr);goto done;
    }
    const void *pubdata=pub.data,*secretdata=secret.data;publen=pub.len;secretlen=secret.len;
    if(gv_interrupted)goto done;
    if(config->armor) {
        if(pgp_armor(&pub,false,pubarmor,sizeof(pubarmor),&publen)||
           pgp_armor(&secret,true,secretarmor,sizeof(secretarmor),&secretlen))goto done;
        pubdata=pubarmor;secretdata=secretarmor;
    }
    if(mkdir(config->output_dir,0700)&&errno!=EEXIST){perror("output directory");goto done;}
    dirfd=open(config->output_dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dirfd<0){perror("output directory");goto done;}
    hex_encode(candidate->fingerprint,20,fp);
    snprintf(pubname,sizeof(pubname),"%s-public.%s",fp,config->armor?"asc":"pgp");
    snprintf(secretname,sizeof(secretname),"%s-private.%s",fp,config->armor?"asc":"pgp");
    /* Create both exclusively before writing either; an existing export is
     * never replaced, including symbolic links. These are final destinations. */
    pubfd=openat(dirfd,pubname,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(pubfd<0){perror("public key output");goto done;}if(fstat(pubfd,&pub_created))goto done;made_pub=1;
    secretfd=openat(dirfd,secretname,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(secretfd<0){perror("private key output");goto done;}if(fstat(secretfd,&secret_created))goto done;made_secret=1;
    if(gv_interrupted||fchmod(secretfd,0600)||write_all(secretfd,secretdata,secretlen)||fsync(secretfd)||
       write_all(pubfd,pubdata,publen)||fchmod(pubfd,0644)||fsync(pubfd)) {
        perror("key output");goto done;
    }
    if(close(secretfd)){secretfd=-1;goto done;}secretfd=-1;
    if(close(pubfd)){pubfd=-1;goto done;}pubfd=-1;
    if(fsync(dirfd)||gv_interrupted)goto done;
    printf("Fingerprint: %s\nLong Key ID: %s\nPublic: %s/%s\nPrivate: %s/%s\n",
        fp,fp+24,config->output_dir,pubname,config->output_dir,secretname);
    rc=0;
done:
    if(secretfd>=0)close(secretfd);if(pubfd>=0)close(pubfd);
    if(rc&&dirfd>=0) {
        struct stat current;
        if(made_secret&&!fstatat(dirfd,secretname,&current,AT_SYMLINK_NOFOLLOW)&&
           current.st_dev==secret_created.st_dev&&current.st_ino==secret_created.st_ino)unlinkat(dirfd,secretname,0);
        if(made_pub&&!fstatat(dirfd,pubname,&current,AT_SYMLINK_NOFOLLOW)&&
           current.st_dev==pub_created.st_dev&&current.st_ino==pub_created.st_ino)unlinkat(dirfd,pubname,0);
    }
    if(dirfd>=0)close(dirfd);
    secure_wipe(&secret,sizeof(secret));secure_wipe(secretarmor,sizeof(secretarmor));
    return rc;
}
int output_verify_file(const char *path) {
    pgp_buffer pub={.len=0};uint8_t fp[20];char hex[41];
    if(pgp_read_public(path,&pub,fp)) {fputs("cannot parse supported OpenPGP v4 key file\n",stderr);return -1;}
    if(gpg_verify_public(&pub,fp,NULL,NULL,0)) {fputs("GnuPG public import or self-signature validation failed\n",stderr);return -1;}
    hex_encode(fp,20,hex);
    printf("Verified public fingerprint and self-signatures: %s\n",hex);
    puts("Secret packets, if present, were not imported or decrypted.");
    return 0;
}
static int read_line_fd(int fd,char *out,size_t cap) {
    if(cap<2)return -1;size_t n=0;int overflow=0;
    for(;;){if(gv_interrupted)return -1;unsigned char c;ssize_t got=read(fd,&c,1);if(got<0){if(errno==EINTR&&!gv_interrupted)continue;return -1;}if(!got||c=='\n')break;
        if(c==0)return -1;
        if(n+1<cap)out[n++]=(char)c;else overflow=1;
    }
    if(n&&out[n-1]=='\r')n--;out[n]=0;return n&&!overflow?0:-1;
}
int read_passphrase(int fd,char *out,size_t cap) {
    if(!out||cap<2)return -1;
    if(fd>=0){int rc=read_line_fd(fd,out,cap);if(rc)secure_wipe(out,cap);return rc;}
    int terminal=open("/dev/tty",O_RDWR|O_CLOEXEC);if(terminal<0)return -1;
    struct termios original,hidden;int rc=-1,changed=0;char confirm[1025]={0};
    if(tcgetattr(terminal,&original))goto done;hidden=original;hidden.c_lflag&=(tcflag_t)~ECHO;
    if(tcsetattr(terminal,TCSAFLUSH,&hidden))goto done;changed=1;
    if(write_all(terminal,"Export passphrase: ",19)||read_line_fd(terminal,out,cap)||
       write_all(terminal,"\nRepeat passphrase: ",20)||read_line_fd(terminal,confirm,sizeof(confirm)))goto done;
    if(!strcmp(out,confirm))rc=0;
done:
    if(changed){int restored;do{restored=tcsetattr(terminal,TCSAFLUSH,&original);}while(restored<0&&errno==EINTR);(void)write_all(terminal,"\n",1);}
    close(terminal);secure_wipe(confirm,sizeof(confirm));if(rc)secure_wipe(out,cap);return rc;
}
#endif
