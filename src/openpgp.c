#include "openpgp.h"
#include "crypto.h"
#include "fingerprint.h"
#include "platform.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void be16(uint8_t *p, size_t x) { p[0] = (uint8_t)(x >> 8); p[1] = (uint8_t)x; }
static void be32(uint8_t *p, uint32_t x) { p[0]=(uint8_t)(x>>24); p[1]=(uint8_t)(x>>16); p[2]=(uint8_t)(x>>8); p[3]=(uint8_t)x; }
static int append(pgp_buffer *b, const void *p, size_t n) {
    if (n > sizeof(b->data) - b->len) return -1;
    memcpy(b->data + b->len, p, n); b->len += n; return 0;
}
static int packet(pgp_buffer *b, unsigned tag, const uint8_t *body, size_t n) {
    uint8_t h[6]; size_t hn;
    h[0] = (uint8_t)(0xc0 | tag);
    if (n < 192) { h[1] = (uint8_t)n; hn = 2; }
    else if (n <= 8383) { size_t m = n - 192; h[1]=(uint8_t)((m>>8)+192); h[2]=(uint8_t)m; hn=3; }
    else { h[1]=255; be32(h+2,(uint32_t)n); hn=6; }
    return append(b,h,hn) || append(b,body,n) ? -1 : 0;
}
static size_t mpi(const uint8_t *p, size_t n, uint8_t *out) {
    while (n && *p == 0) { p++; n--; }
    unsigned bits = (unsigned)n * 8;
    if (n) { uint8_t v = *p; while (!(v & 0x80)) { bits--; v <<= 1; } }
    be16(out,bits); memcpy(out+2,p,n); return n+2;
}
void pgp_ed25519_body(const uint8_t pub[32], uint32_t created, uint8_t body[PGP_ED25519_BODY_LEN]) {
    static const uint8_t parameters[] = {22,9,0x2b,6,1,4,1,0xda,0x47,0x0f,1,1,7,0x40};
    body[0]=4; be32(body+1,created); memcpy(body+5,parameters,sizeof(parameters)); memcpy(body+19,pub,32);
}
static void cv25519_body(const uint8_t pub[32], uint32_t created, uint8_t body[56]) {
    static const uint8_t params[] = {18,10,0x2b,6,1,4,1,0x97,0x55,1,5,1,1,7,0x40};
    body[0]=4; be32(body+1,created); memcpy(body+5,params,sizeof(params)); memcpy(body+20,pub,32);
    /* RFC 6637 KDF: reserved=1, SHA-256, AES-128. */
    memcpy(body+52,(uint8_t[]){3,1,8,7},4);
}
static int framed_key(pgp_buffer *b, const uint8_t *body, size_t n) {
    uint8_t h[3] = {0x99,0,0}; be16(h+1,n);
    return append(b,h,3) || append(b,body,n) ? -1 : 0;
}
static int now32(uint32_t *out) {
    time_t t = time(NULL);
    if (t < 0 || (uintmax_t)t > UINT32_MAX) return -1;
    *out=(uint32_t)t; return 0;
}

static int signature(const gv_candidate *c, unsigned type, const uint8_t *signed_data,
                      size_t signed_len, pgp_buffer *out) {
    uint8_t hashed[128], header[134], raw_sig[64], digest[32], body[256];
    uint32_t now;
    if (now32(&now) || now < c->created) return -1;
    size_t h=0;
    hashed[h++]=5; hashed[h++]=2; be32(hashed+h,now); h+=4;
    hashed[h++]=22; hashed[h++]=33; hashed[h++]=4;
    memcpy(hashed+h,c->fingerprint,20); h+=20;
    if (type == 0x13 || type == 0x18) {
        hashed[h++]=2; hashed[h++]=27; hashed[h++]=(type==0x13 ? 3 : 12);
    }
    if (type == 0x13) {
        const uint8_t prefs[] = {4,11,9,8,7, 4,21,10,9,8, 4,22,2,1,0, 2,30,1, 2,25,1};
        memcpy(hashed+h,prefs,sizeof(prefs)); h+=sizeof(prefs);
    }
    header[0]=4; header[1]=(uint8_t)type; header[2]=22; header[3]=8;
    be16(header+4,h); memcpy(header+6,hashed,h);
    size_t header_len=6+h;
    pgp_buffer preimage = {.len=0};
    uint8_t trailer[6]={4,0xff,0,0,0,0}; be32(trailer+2,(uint32_t)header_len);
    if (append(&preimage,signed_data,signed_len) || append(&preimage,header,header_len) || append(&preimage,trailer,6)) return -1;
    crypto_sha256(preimage.data,preimage.len,digest);
    if (crypto_ed25519_sign(c->seed,digest,32,raw_sig)) return -1;
    memcpy(body,header,header_len); size_t b=header_len;
    be16(body+b,10); b+=2; body[b++]=9; body[b++]=16;
    memcpy(body+b,c->fingerprint+12,8); b+=8;
    memcpy(body+b,digest,2); b+=2;
    /* R and S stay in native little-endian byte order inside their MPIs. */
    b+=mpi(raw_sig,32,body+b); b+=mpi(raw_sig+32,32,body+b);
    return packet(out,2,body,b);
}
int pgp_sign_detached(const gv_candidate *c, const uint8_t *data, size_t n, pgp_buffer *sig) {
    sig->len=0; return signature(c,0,data,n,sig);
}

static int secret_packet(pgp_buffer *out, unsigned tag, const uint8_t *public_body, size_t public_len,
                          const uint8_t secret[32], const char *pass) {
    uint8_t body[256], plain[54], key[32]={0}, salt[8], iv[16];
    const uint8_t count = 255;
    memcpy(body,public_body,public_len); size_t n=public_len;
    size_t sn=mpi(secret,32,plain);
    int rc=-1;
    if (!pass) {
        body[n++]=0;
        unsigned sum=0; for (size_t i=0;i<sn;i++) sum+=plain[i];
        memcpy(body+n,plain,sn); n+=sn; be16(body+n,sum & 65535u); n+=2;
    } else {
        if (platform_random(salt,sizeof(salt)) || platform_random(iv,sizeof(iv))) goto done;
        /* 0xff encodes 65,011,712 hashed octets (not iterations). */
        if (crypto_s2k(pass,salt,count,key)) goto done;
        crypto_sha1(plain,sn,plain+sn); sn+=20;
        body[n++]=254; body[n++]=9; /* SHA-1 integrity, AES-256 */
        body[n++]=3; body[n++]=8; /* iterated salted S2K, SHA-256 */
        memcpy(body+n,salt,8); n+=8; body[n++]=count;
        memcpy(body+n,iv,16); n+=16;
        if (crypto_aes256_cfb(key,iv,plain,sn,body+n,1)) goto done;
        n+=sn;
    }
    rc=packet(out,tag,body,n);
done:
    secure_wipe(plain,sizeof(plain)); secure_wipe(key,sizeof(key)); secure_wipe(body,sizeof(body));
    return rc;
}
int pgp_build_key(const gv_candidate *c, const char *uid, bool subkey, const char *passphrase,
                  pgp_buffer *public_key, pgp_buffer *secret_key) {
    uint8_t body[51], check_pub[32], check_fp[20], sub_secret[32]={0}, sub_pub[32], sub_body[56], sub_mpi[32]={0};
    uint32_t created = 0;
    size_t uid_len=strlen(uid);
    public_key->len=secret_key->len=0;
    if (!uid_len || uid_len > 1024 || (passphrase && !*passphrase)) return -1;
    if (crypto_ed25519_public(c->seed,check_pub) || memcmp(check_pub,c->public_key,32)) return -1;
    pgp_ed25519_body(c->public_key,c->created,body);
    if (fingerprint_v4(body,sizeof(body),check_fp) || memcmp(check_fp,c->fingerprint,20)) return -1;
    pgp_buffer certification={.len=0}, preimage={.len=0};
    uint8_t uid_header[5]={0xb4,0,0,0,0}; be32(uid_header+1,(uint32_t)uid_len);
    if (framed_key(&preimage,body,sizeof(body)) || append(&preimage,uid_header,5) || append(&preimage,uid,uid_len) ||
        signature(c,0x13,preimage.data,preimage.len,&certification) ||
        packet(public_key,6,body,sizeof(body)) || secret_packet(secret_key,5,body,sizeof(body),c->seed,passphrase) ||
        packet(public_key,13,(const uint8_t*)uid,uid_len) || packet(secret_key,13,(const uint8_t*)uid,uid_len) ||
        append(public_key,certification.data,certification.len) || append(secret_key,certification.data,certification.len)) goto fail;
    if (!subkey) return 0;
    if (platform_random(sub_secret,32) || now32(&created) || created < c->created) goto fail;
    sub_secret[0]&=248; sub_secret[31]&=127; sub_secret[31]|=64;
    if (crypto_x25519_public(sub_secret,sub_pub)) goto fail;
    for (size_t i=0;i<32;i++) sub_mpi[i]=sub_secret[31-i];
    cv25519_body(sub_pub,created,sub_body);
    preimage.len=certification.len=0;
    if (framed_key(&preimage,body,sizeof(body)) || framed_key(&preimage,sub_body,sizeof(sub_body)) ||
        signature(c,0x18,preimage.data,preimage.len,&certification) ||
        packet(public_key,14,sub_body,sizeof(sub_body)) || secret_packet(secret_key,7,sub_body,sizeof(sub_body),sub_mpi,passphrase) ||
        append(public_key,certification.data,certification.len) || append(secret_key,certification.data,certification.len)) goto fail;
    secure_wipe(sub_secret,sizeof(sub_secret)); secure_wipe(sub_mpi,sizeof(sub_mpi)); return 0;
fail:
    secure_wipe(sub_secret,sizeof(sub_secret)); secure_wipe(sub_mpi,sizeof(sub_mpi));
    secure_wipe(secret_key,sizeof(*secret_key)); public_key->len=0; return -1;
}

static uint32_t crc24(const uint8_t *p,size_t n) {
    uint32_t c=0xb704ce;
    while(n--) { c^=(uint32_t)*p++<<16; for(unsigned k=0;k<8;k++) { c<<=1; if(c&0x1000000)c^=0x1864cfb; } }
    return c&0xffffff;
}
static const char base64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t b64_encode(const uint8_t *p,size_t n,char *out) {
    size_t j=0;
    for(size_t i=0;i<n;i+=3) {
        uint32_t v=(uint32_t)p[i]<<16;
        if(i+1<n)v|=(uint32_t)p[i+1]<<8;
        if(i+2<n)v|=p[i+2];
        out[j++]=base64[v>>18]; out[j++]=base64[(v>>12)&63];
        out[j++]=i+1<n?base64[(v>>6)&63]:'='; out[j++]=i+2<n?base64[v&63]:'=';
    }
    return j;
}
int pgp_armor(const pgp_buffer *in, bool secret, char *out, size_t cap, size_t *n) {
    if(in->len > PGP_BUFFER_MAX) return -1;
    char encoded[(PGP_BUFFER_MAX+2)/3*4];
    size_t len=b64_encode(in->data,in->len,encoded);
    const char *kind=secret?"PRIVATE":"PUBLIC";
    if(cap < len + len/64 + 128) return -1;
    int h=snprintf(out,cap,"-----BEGIN PGP %s KEY BLOCK-----\n\n",kind);
    if(h<0) return -1;
    size_t used=(size_t)h;
    for(size_t i=0;i<len;i+=64) {size_t part=len-i<64?len-i:64; memcpy(out+used,encoded+i,part);used+=part;out[used++]='\n';}
    uint32_t crc=crc24(in->data,in->len); uint8_t c[3]={(uint8_t)(crc>>16),(uint8_t)(crc>>8),(uint8_t)crc};
    out[used++]='=';used+=b64_encode(c,3,out+used);out[used++]='\n';
    h=snprintf(out+used,cap-used,"-----END PGP %s KEY BLOCK-----\n",kind);
    secure_wipe(encoded,sizeof(encoded));
    if(h<0 || (size_t)h>=cap-used)return -1;
    *n=used+(size_t)h; return 0;
}

/* Deliberately bounded parser for v4 Ed25519Legacy / Curve25519Legacy exports. */
static int b64_value(unsigned char c) {
    const char *p=strchr(base64,c); return p && c ? (int)(p-base64) : -1;
}
static int b64_decode(const char *s,size_t n,uint8_t *out,size_t cap,size_t *len) {
    if(n%4)return -1;
    size_t j=0;
    for(size_t i=0;i<n;i+=4) {
        int a=b64_value((unsigned char)s[i]),b=b64_value((unsigned char)s[i+1]);
        int c=s[i+2]=='='?0:b64_value((unsigned char)s[i+2]);
        int d=s[i+3]=='='?0:b64_value((unsigned char)s[i+3]);
        if(a<0||b<0||c<0||d<0||(s[i+2]=='='&&s[i+3]!='=')||
           ((s[i+2]=='='||s[i+3]=='=')&&i+4!=n)) return -1;
        size_t bytes=s[i+2]=='='?1:(s[i+3]=='='?2:3);
        if(j+bytes>cap)return -1;
        uint32_t v=(uint32_t)a<<18|(uint32_t)b<<12|(uint32_t)c<<6|(uint32_t)d;
        if((bytes==1&&(v&65535))||(bytes==2&&(v&255)))return -1;
        out[j++]=(uint8_t)(v>>16); if(bytes>1)out[j++]=(uint8_t)(v>>8); if(bytes>2)out[j++]=(uint8_t)v;
    }
    *len=j;return 0;
}
static int dearmor(char *text,size_t n,pgp_buffer *binary) {
    char compact[(PGP_BUFFER_MAX+2)/3*4+4]; size_t used=0;
    bool data=false,ended=false,have_crc=false;
    const char *begin_pub="-----BEGIN PGP PUBLIC KEY BLOCK-----";
    const char *begin_sec="-----BEGIN PGP PRIVATE KEY BLOCK-----";
    const char *end_pub="-----END PGP PUBLIC KEY BLOCK-----";
    const char *end_sec="-----END PGP PRIVATE KEY BLOCK-----";
    size_t begin_len=0,end_len=0;const char *footer=NULL;
    uint8_t supplied_crc[3];
    char *p=text,*end=text+n;
    if(n>=strlen(begin_pub)&&!memcmp(p,begin_pub,strlen(begin_pub))) {
        begin_len=strlen(begin_pub); end_len=strlen(end_pub);footer=end_pub;
    } else if(n>=strlen(begin_sec)&&!memcmp(p,begin_sec,strlen(begin_sec))) {
        begin_len=strlen(begin_sec); end_len=strlen(end_sec);footer=end_sec;
    } else return -1;
    if((size_t)(end-p)<begin_len+1 || (p[begin_len]!='\n'&&p[begin_len]!='\r'))return -1;
    char *first=memchr(p,'\n',n); if(!first)return -1;
    if((size_t)(first-p)!=begin_len && ((size_t)(first-p)!=begin_len+1||p[begin_len]!='\r'))return -1;
    p=first+1;
    while(p<end) {
        char *next=memchr(p,'\n',(size_t)(end-p)); size_t ln=next?(size_t)(next-p):(size_t)(end-p);
        if(ln&&p[ln-1]=='\r')ln--;
        if(!data) {if(!ln)data=true;else if(!memchr(p,':',ln))return -1;}
        else if(ln==end_len&&!memcmp(p,footer,end_len)) {
            char *tail=next?next+1:end;
            while(tail<end){if(!isspace((unsigned char)*tail++))return -1;}
            ended=true; break;
        }
        else if(ln>=9&&!memcmp(p,"-----END ",9)) return -1;
        else if(ln&&p[0]=='=') {size_t cn=0; if(have_crc||ln!=5||b64_decode(p+1,4,supplied_crc,3,&cn)||cn!=3)return -1;have_crc=true;}
        else if(ln) {if(have_crc||ln>76||used+ln>sizeof(compact))return -1;memcpy(compact+used,p,ln);used+=ln;}
        p=next?next+1:end;
    }
    int rc=-1;
    if(ended && b64_decode(compact,used,binary->data,sizeof(binary->data),&binary->len)==0) {
        uint32_t crc=crc24(binary->data,binary->len);
        if(!have_crc||((uint32_t)supplied_crc[0]<<16|(uint32_t)supplied_crc[1]<<8|supplied_crc[2])==crc)rc=0;
    }
    secure_wipe(compact,sizeof(compact));return rc;
}
static int packet_header(const uint8_t *p,size_t left,unsigned *tag,size_t *header,size_t *body) {
    if(left<2||!(p[0]&128))return -1;
    if(p[0]&64) {
        *tag=p[0]&63;uint8_t l=p[1];
        if(l<192){*header=2;*body=l;}
        else if(l<224){if(left<3)return -1;*header=3;*body=((size_t)(l-192)<<8)+p[2]+192;}
        else if(l==255){if(left<6)return -1;*header=6;*body=(size_t)p[2]<<24|(size_t)p[3]<<16|(size_t)p[4]<<8|p[5];}
        else return -1;
    } else {
        *tag=(p[0]>>2)&15;unsigned ll=p[0]&3;
        if(ll==3)return -1;
        size_t bytes=(size_t)1<<ll; if(left<1+bytes)return -1;
        *header=1+bytes;*body=0; for(size_t i=0;i<bytes;i++)*body=(*body<<8)|p[1+i];
    }
    return *body<=left-*header?0:-1;
}
static int public_length(const uint8_t *p,size_t n,size_t *len) {
    if(n<8||p[0]!=4||(p[5]!=22&&p[5]!=18))return -1;
    size_t at=7+(size_t)p[6]; if(at+2>n)return -1;
    size_t bits=(size_t)p[at]<<8|p[at+1];at+=2;
    size_t bytes=(bits+7)/8;if(bytes>n-at)return -1;at+=bytes;
    if(p[5]==18){if(at>=n)return -1;size_t k=p[at++];if(k>n-at)return -1;at+=k;}
    *len=at;return 0;
}
int pgp_read_public(const char *path,pgp_buffer *out,uint8_t fp[20]) {
    char input[32768];pgp_buffer binary={.len=0};int rc=-1;
    size_t pos=0;unsigned primaries=0;
    FILE *f=fopen(path,"rb");if(!f)return -1;
    size_t n=fread(input,1,sizeof(input),f);int bad=ferror(f)||n==sizeof(input);fclose(f);
    if(bad||!n)goto done;
    if(n>=10&&!memcmp(input,"-----BEGIN",10)){if(dearmor(input,n,&binary))goto done;}
    else{if(n>sizeof(binary.data))goto done;memcpy(binary.data,input,n);binary.len=n;}
    out->len=0;
    while(pos<binary.len) {
        unsigned tag;size_t h,b;
        if(packet_header(binary.data+pos,binary.len-pos,&tag,&h,&b))goto done;
        const uint8_t *p=binary.data+pos+h;size_t pub_len;
        if(tag==5||tag==6||tag==7||tag==14) {
            if(public_length(p,b,&pub_len))goto done;
            if((tag==6||tag==14)&&pub_len!=b)goto done;
            if(tag==5||tag==6){if(++primaries!=1||fingerprint_v4(p,pub_len,fp))goto done;}
            if(!primaries||packet(out,(tag==5?6:(tag==7?14:tag)),p,pub_len))goto done;
        }else if(tag==13||tag==2){if(!primaries||packet(out,tag,p,b))goto done;}
        else goto done;
        pos+=h+b;
    }
    if(primaries==1)rc=0;
done:
    secure_wipe(input,sizeof(input));secure_wipe(&binary,sizeof(binary));return rc;
}
