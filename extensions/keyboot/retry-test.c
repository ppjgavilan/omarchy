#include "retry.h"
#define CHECK(expr) do { if(!(expr)) return __LINE__; } while(0)
int main(int argc, char **argv){
    CHECK(argc==2);
    const char *d=argv[1];
    CHECK(kb_budget(d,-1,1)==48);
    CHECK(kb_budget(d,0,1)==47);
    CHECK(kb_budget(d,1,1)==47);
    CHECK(kb_budget(d,2,0)==42);
    CHECK(kb_budget(d,3,0)==41);
    CHECK(kb_budget(d,8,0)==0);
    CHECK(kb_budget(d,8,1)==0);
    CHECK(kb_budget(d,7,0)==41);
    CHECK(kb_budget(d,7,0)==41);
    CHECK(kb_budget(d,7,1)==0);
    CHECK(kb_budget(d,6,0)==42);
    CHECK(kb_budget(d,6,1)==0);
    CHECK(kb_budget(d,5,0)==46);
    CHECK(kb_budget(d,8,1)==46);
    puts("PASS three submissions, fourth refused, scans free and last hardware retry reserved");
    return 0;
}
