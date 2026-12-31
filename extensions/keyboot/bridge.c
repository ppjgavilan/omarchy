#define _GNU_SOURCE
#include <libcryptsetup.h>
#include <fido.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <json-c/json.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include "binding.h"
#include <sys/file.h>
#include <fcntl.h>
#include "retry.h"
#define SPLASH_RUN "/run/omarchy-splash"

/* Discovery is a UI hint. Only successful activation with the bound token
   and slot allows the boot hook to issue its single-use claim. */
static int recognize(struct crypt_device *cd, const struct route *rte, const char *path, int *retries) {
    const char *raw=NULL;
    if(crypt_token_json_get(cd,rte->token,&raw)<0 || !raw) return 30;
    struct json_object *obj=json_tokener_parse(raw), *value=NULL;
    unsigned char id[3072], challenge[32], digest[32];
    int n=0,rc=30,opened=0;
    fido_dev_t *dev=NULL;
    fido_assert_t *a=NULL;
    if(!obj || !json_object_object_get_ex(obj,"fido2-credential",&value)) goto out;
    const char *str=json_object_get_string(value);
    if(!str) goto out;
    size_t len=strlen(str);
    if(len<4 || len>4000 || len%4) goto out;
    n=EVP_DecodeBlock(id,(const unsigned char *)str,(int)len);
    if(n<=2) goto out;
    n-=(str[len-1]=='=')+(str[len-2]=='=');
    if(!SHA256(id,n,digest) || memcmp(digest,rte->expected,32) ||
        getrandom(challenge,32,0)!=32) goto out;
    fido_init(0);
    dev=fido_dev_new();
    a=fido_assert_new();
    if(!dev || !a || fido_dev_open(dev,path)!=FIDO_OK) goto out;
    opened=1;
    if(fido_dev_set_timeout(dev,3000)!=FIDO_OK ||
       fido_assert_set_rp(a,"io.systemd.cryptsetup")!=FIDO_OK ||
       fido_assert_set_clientdata_hash(a,challenge,32)!=FIDO_OK ||
       fido_assert_allow_cred(a,id,n)!=FIDO_OK ||
       fido_assert_set_up(a,FIDO_OPT_FALSE)!=FIDO_OK) goto out;
    int r=fido_dev_get_assert(dev,a,NULL);
    if(r==FIDO_OK && fido_assert_count(a)==1) {
        rc=fido_dev_get_retry_count(dev,retries)==FIDO_OK && *retries>=0 ? 0 : 48;
    }
    else if(r==FIDO_ERR_NO_CREDENTIALS) rc=14;
out:
    if(opened) fido_dev_close(dev);
    if(a) fido_assert_free(&a);
    if(dev) fido_dev_free(&dev);
    if(obj) json_object_put(obj);
    return rc;
}
static const struct route *select_key(struct crypt_device *cd, const char *path, int *status, int *retries){
    const struct route *match=NULL;
    for(size_t i=0;i<sizeof(routes)/sizeof(routes[0]);i++){
        int count=-1, result=recognize(cd,&routes[i],path,&count);
        if(result==14) continue;
        if(result || match){ *status=result ? result : 14; return NULL; }
        match=&routes[i];
        *retries=count;
    }
    *status=match ? 0 : 14;
    return match;
}
/* Compare the displayed enrollment at submission, before reading a PIN. */
static int route_tag(const struct route *r, char *tag, size_t capacity) {
    int n = snprintf(tag,capacity,"%s:%d",r->account,r->token);
    return n>0 && (size_t)n<capacity;
}
static int same_route(const struct route *r, const char *hint) {
    char tag[64];
    return hint && route_tag(r,tag,sizeof tag) && !strcmp(tag,hint);
}

int main(int argc,char **argv){
    struct rlimit zero={0,0};
    struct crypt_device *cd=NULL;
    char secret[1025]={0};
    int status=31, retries=-1, lockfd=-1;
    if(setrlimit(RLIMIT_CORE,&zero) || argc<3 || argc>4) return 31;
    const struct route *selected=NULL;
    int recovery=!strcmp(argv[1],"recovery");
    const char *path=DISK;
    struct stat s;
    if(stat(path,&s) || !S_ISBLK(s.st_mode))return 32;
    if(crypt_init(&cd,path)<0 || crypt_load(cd,CRYPT_LUKS2,NULL)<0 ||
       !crypt_get_uuid(cd) || strcmp(crypt_get_uuid(cd),VOLUME_UUID)) goto end;
    if(!recovery){
        if(strcmp(argv[1],"pin") && strcmp(argv[1],"scan")) goto end;
        if(!strcmp(argv[1],"pin")){
            lockfd=open(SPLASH_RUN "/keyboot.pin.lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
            if(lockfd<0 || flock(lockfd,LOCK_EX|LOCK_NB)!=0){ status=48; goto end; }
        }
        selected=select_key(cd,argv[2],&status,&retries);
        if(!status && retries<=1) status=47;
        if(!status && !strcmp(argv[1],"scan")) status=kb_budget(SPLASH_RUN,retries,0);
        if(!strcmp(argv[1],"scan")){
            if(selected && (status==0 || status==41 || status==42)) {
                char tag[64];
                if(route_tag(selected,tag,sizeof tag)) puts(tag);
                else status=14;
            }
            goto end;
        }
        if(status || !selected) goto end;
        /* A key change between the display and submission must restart discovery. */
        if(argc!=4 || !same_route(selected,argv[3])){ status=14; goto end; }
    }
    status=10;
    size_t n=fread(secret,1,sizeof secret,stdin);
    if(!feof(stdin)||ferror(stdin)||!n||n>=sizeof secret||memchr(secret,0,n)||
       memchr(secret,'\n',n)||memchr(secret,'\r',n)||(!recovery&&(n<4||n>63)))goto end;
    if(!recovery){
        status=kb_budget(SPLASH_RUN,retries,1);
        if(status) goto end;
    }
    int slot=recovery ? crypt_activate_by_passphrase(cd,MAPPER,RECOVERY,secret,n,OPTIONS) :
        crypt_activate_by_token_pin(cd,MAPPER,"systemd-fido2",selected->token,secret,n,NULL,OPTIONS);
    status=slot==(recovery ? RECOVERY : selected->slot) ? 0 : 23;
    if(!status && !recovery) printf("%s %d\n",selected->account,selected->token);
end:
    explicit_bzero(secret,sizeof secret);
    if(cd) crypt_free(cd);
    if(lockfd>=0)close(lockfd);
    return status;
}
