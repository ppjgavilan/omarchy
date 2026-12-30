#ifndef KEYBOOT_RETRY_H
#define KEYBOOT_RETRY_H
#include <sys/stat.h>
#include <errno.h>
#include <stdio.h>
/* The check and the reservation run under the same advisory lock in pin
   mode. The markers belong to the initramfs and survive compositor restarts. */
static int kb_budget(const char *dir, int retries, int reserve) {
    if (retries < 0) return 48;
    if (retries <= 1) return 47;
    char path[512];
    for (int i=1;i<=3;i++) {
        int n=snprintf(path,sizeof path,"%s/keyboot-try-%d",dir,i);
        if(n<0 || (size_t)n>=sizeof path) return 48;
        struct stat st;
        if(lstat(path,&st)==0){
            if(!S_ISDIR(st.st_mode)) return 48;
            continue;
        }
        if(errno!=ENOENT) return 48;
        if(reserve) return mkdir(path,0700)==0 ? 0 : 48;
        int left=4-i;
        if(left>retries-1) left=retries-1;
        return left==3 ? 0 : left==2 ? 41 : 42;
    }
    return 46;
}
#endif
