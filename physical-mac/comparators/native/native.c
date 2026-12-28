/* Native permutation-only reference driver. B raw states per synchronous call.
   check is correctness only. bench records both call-time and window throughput.
   No LTO. The driver validates every output outside the recorded interval. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <inttypes.h>
void permute_batch(const uint8_t *,uint8_t *,size_t,int);
static void require(int b,const char *s){if(!b){fprintf(stderr,"%s\n",s);exit(2);}}
static size_t number(const char *s,size_t top){
    char *end=NULL;unsigned long a=strtoul(s,&end,10);
    require(*s && end && !*end && a>0 && a<=top,"bad positive integer");return a;
}
static uint64_t tick(void){
    struct timespec t;
#ifdef __APPLE__
    require(!clock_gettime(CLOCK_UPTIME_RAW,&t),"clock");
#else
    require(!clock_gettime(CLOCK_MONOTONIC,&t),"clock");
#endif
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static void load(const char *name,uint8_t *buf,size_t sz){
    FILE *f=fopen(name,"rb");require(f!=NULL,"open");
    require(fread(buf,1,sz,f)==sz && fgetc(f)==EOF && !ferror(f),"wrong corpus length");fclose(f);
}
int main(int argc,char **argv){
    require(argc==7,"native check|latency|window scalar|pair B x.bin y.bin calls");
    int paired=!strcmp(argv[2],"pair"),check=!strcmp(argv[1],"check"),lat=!strcmp(argv[1],"latency");
    require(paired || !strcmp(argv[2],"scalar"),"bad backend");
    require(check || lat || !strcmp(argv[1],"window"),"bad test");
    size_t b=number(argv[3],4096),n=number(argv[6],1000000),sz=200*b;
    require(n%8==0,"whole 8-vector cycles required");
    size_t chunks=check?8:lat?1:n;
    require(sz*chunks<=256ULL*1024*1024,"window exceeds 256 MiB; use shorter blocks");
    uint8_t *x=malloc(sz*8),*y=malloc(sz*8),*out=malloc(sz*chunks);
    uint64_t *dt=calloc(n,sizeof(uint64_t));
    require(x && y && out && dt,"allocation");
    load(argv[4],x,8*sz);load(argv[5],y,8*sz);
    memset(out,0xa5,sz*chunks);
    for(size_t j=0;j<8;j++){
        permute_batch(x+sz*j,out,b,paired);
        require(!memcmp(out,y+sz*j,sz),"preflight mismatch");
    }
    if(check){puts("exact 8/8");goto end;}
    for(size_t j=0;j<64;j++)permute_batch(x+sz*(j%8),out,b,paired);
    if(lat){
        for(size_t j=0;j<n;j++){
            const uint8_t *p=x+sz*(j%8);
            uint64_t t0=tick();permute_batch(p,out,b,paired);dt[j]=tick()-t0;
            require(!memcmp(out,y+sz*(j%8),sz),"latency mismatch");
        }
        puts("iteration,batch,ns");
        for(size_t j=0;j<n;j++)printf("%zu,%zu,%" PRIu64 "\n",j,b,dt[j]);
    }else{
        uint64_t t0=tick();
        for(size_t j=0;j<n;j++)permute_batch(x+sz*(j%8),out+j*sz,b,paired);
        uint64_t ns=tick()-t0;
        for(size_t j=0;j<n;j++)require(!memcmp(out+j*sz,y+sz*(j%8),sz),"window mismatch");
        puts("calls,batch,ns,states");printf("%zu,%zu,%" PRIu64 ",%zu\n",n,b,ns,n*b);
    }
end:
    free(dt);free(x);free(y);free(out);return 0;
}
