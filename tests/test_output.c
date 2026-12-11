#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "output.h"
#include "crypto.h"
#include "fingerprint.h"
#include "platform.h"
#include "vanity.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void empty_dir(const char *path) {
    DIR *d=opendir(path);assert(d);struct dirent *e;char file[8192];
    while((e=readdir(d))) {
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        assert(snprintf(file,sizeof(file),"%s/%s",path,e->d_name)>0);assert(unlink(file)==0);
    }
    closedir(d);assert(rmdir(path)==0);
}
static void cancel(int signo) {(void)signo;gv_interrupted=1;}
static void cancellation_tests(const pgp_buffer *pub,const uint8_t fp[20]) {
    struct sigaction action={0},old;action.sa_handler=cancel;sigemptyset(&action.sa_mask);
    assert(sigaction(SIGALRM,&action,&old)==0);
    /* A pipe remains open without data; interruption must return and wipe. */
    int p[2];assert(pipe(p)==0);char pass[32];memset(pass,'x',sizeof(pass));
    alarm(1);double start=platform_monotonic();
    assert(read_passphrase(p[0],pass,sizeof(pass))!=0);
    assert(gv_interrupted&&platform_monotonic()-start<3.0);
    for(size_t i=0;i<sizeof(pass);i++)assert(pass[i]==0);
    close(p[0]);close(p[1]);gv_interrupted=0;
    /* An external verifier may close stdout while remaining alive. Its wait
     * must still observe cancellation rather than block until child exit. */
    char dir[]="/tmp/gpg-vanity-child-test-XXXXXX";assert(mkdtemp(dir));char path[512];
    snprintf(path,sizeof(path),"%s/gpg",dir);
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0700);assert(fd>=0);
    const char shim[]="#!/bin/sh\n/bin/cat >/dev/null\nexec >/dev/null\nexec /bin/sleep 10\n";
    assert(write(fd,shim,sizeof(shim)-1)==(ssize_t)(sizeof(shim)-1));assert(close(fd)==0);
    const char *oldpath=getenv("PATH");char *saved=oldpath?strdup(oldpath):NULL;
    assert(setenv("PATH",dir,1)==0);alarm(1);start=platform_monotonic();
    assert(gpg_verify_public(pub,fp,NULL,NULL,0)!=0);
    assert(gv_interrupted&&platform_monotonic()-start<3.0);alarm(0);gv_interrupted=0;
    if(saved){assert(setenv("PATH",saved,1)==0);free(saved);}else assert(unsetenv("PATH")==0);
    assert(unlink(path)==0&&rmdir(dir)==0);assert(sigaction(SIGALRM,&old,NULL)==0);
}
int main(void) {
    assert(crypto_init()==0);
    gv_candidate c={0};uint8_t body[51];
    assert(platform_random(c.seed,32)==0);
    c.created=(uint32_t)time(NULL);
    assert(crypto_ed25519_public(c.seed,c.public_key)==0);
    pgp_ed25519_body(c.public_key,c.created,body);assert(fingerprint_v4(body,51,c.fingerprint)==0);
    const uint8_t msg[]="independent check";
    pgp_buffer pub={0},sec={0},proof={0};
    assert(pgp_build_key(&c,"Verification <test@example.invalid>",true,"test passphrase",&pub,&sec)==0);
    assert(pgp_sign_detached(&c,msg,sizeof(msg)-1,&proof)==0);
    assert(gpg_verify_public(&pub,c.fingerprint,&proof,msg,sizeof(msg)-1)==0);
    assert(gpg_verify_public(&pub,c.fingerprint,&proof,(const uint8_t*)"altered",7)!=0);
    uint8_t wrong[20];memcpy(wrong,c.fingerprint,20);wrong[0]^=1;
    assert(gpg_verify_public(&pub,wrong,NULL,NULL,0)!=0);
    cancellation_tests(&pub,c.fingerprint);
    pub.data[pub.len-1]^=1;
    assert(gpg_verify_public(&pub,c.fingerprint,NULL,NULL,0)!=0);
    secure_wipe(&sec,sizeof(sec));

    char dir[]="/tmp/gpg-vanity-output-test-XXXXXX";assert(mkdtemp(dir));
    gv_config conf={0};strcpy(conf.uid,"File test <test@example.invalid>");strcpy(conf.output_dir,dir);
    conf.armor=true;conf.encryption_subkey=true;
    assert(output_key(&conf,&c,"test passphrase")==0);
    char fp[41],pubfile[8192],secfile[8192];hex_encode(c.fingerprint,20,fp);
    snprintf(pubfile,sizeof(pubfile),"%s/%s-public.asc",dir,fp);
    snprintf(secfile,sizeof(secfile),"%s/%s-private.asc",dir,fp);
    struct stat st;assert(stat(pubfile,&st)==0&&(st.st_mode&0777)==0644);
    assert(stat(secfile,&st)==0&&(st.st_mode&0777)==0600);off_t size=st.st_size;
    assert(output_verify_file(secfile)==0);
    assert(output_key(&conf,&c,"test passphrase")!=0);
    assert(stat(secfile,&st)==0&&st.st_size==size);
    assert(unlink(pubfile)==0);
    /* Failure to create the secret destination removes only our new public file. */
    assert(output_key(&conf,&c,"test passphrase")!=0);
    assert(lstat(pubfile,&st)<0&&errno==ENOENT);
    assert(stat(secfile,&st)==0&&st.st_size==size);
    assert(unlink(secfile)==0);
    assert(symlink("/dev/null",secfile)==0);
    assert(output_key(&conf,&c,"test passphrase")!=0);
    assert(lstat(secfile,&st)==0&&S_ISLNK(st.st_mode));
    assert(lstat(pubfile,&st)<0&&errno==ENOENT);
    empty_dir(dir);
    int p[2];assert(pipe(p)==0);assert(write(p[1],"one passphrase\n",15)==15);close(p[1]);
    char pass[64];assert(read_passphrase(p[0],pass,sizeof(pass))==0&&!strcmp(pass,"one passphrase"));close(p[0]);secure_wipe(pass,sizeof(pass));
    assert(pipe(p)==0);assert(write(p[1],"\n",1)==1);close(p[1]);assert(read_passphrase(p[0],pass,sizeof(pass))!=0);close(p[0]);
    secure_wipe(&c,sizeof(c));puts("GnuPG import, self-signatures, possession proof, tamper rejection, file permissions and no-overwrite: OK");
    return 0;
}
