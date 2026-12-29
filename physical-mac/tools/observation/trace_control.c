/* Synthetic, separate control. Build -O0 -g -fno-inline -fno-lto, inspect final disassembly.
   Do not include any identifying information in the random 128-bit challenge. */
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <inttypes.h>
#if defined(__APPLE__) && !defined(TEST_STUB)
#include <os/log.h>
#include <os/signpost.h>
#define ORIGIN "mac"
#elif defined(TEST_STUB) && !defined(__APPLE__)
#define ORIGIN "fixture"
#else
#error "Only genuine Apple build, or explicitly marked non-Apple test stub"
#endif

typedef struct {uint64_t lo,wall,hi;} anchor;
static uint64_t ns(clockid_t id) {
    struct timespec t;
    if (clock_gettime(id,&t)) exit(3);
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static anchor tick(void) {
    anchor a;
    a.lo=ns(CLOCK_MONOTONIC); a.wall=ns(CLOCK_REALTIME); a.hi=ns(CLOCK_MONOTONIC);
    return a;
}
#define NI __attribute__((noinline))
NI uint64_t active_control(void) {
    volatile uint64_t sum=0;
    for (unsigned i=0;i<50000;i++) sum+=i;
    return sum;
}
NI uint64_t matched_decoy(void) {
    volatile uint64_t sum=0;
    for (unsigned i=50000;i>0;i--) sum+=(i-1);
    return sum;
}
NI void phase_boundary(unsigned i) {
    static volatile unsigned x;
    x=i;
    (void)x;
}
int main(int argc,char **argv) {
    if(argc!=3 || strlen(argv[1])!=32 || strspn(argv[1],"0123456789abcdef")!=32 ||
       strlen(argv[2])!=8 || strspn(argv[2],"01234567")!=8) return 2;
    for(char c='0';c<='7';++c) if(!strchr(argv[2],c)) return 2;
#ifndef TEST_STUB
    os_log_t log=os_log_create("org.keccak.research.diagnostic","TraceControl");
    if(!log) return 3;
#endif
    for(unsigned i=0;i<8;i++){
        unsigned code=(unsigned)(argv[2][i]-'0'), count=code%4, mark=code/4;
        uint64_t sid=0,sum=0;
        int begin_enabled=-1,end_enabled=-1;
        struct timespec delay={0, (long)(4+((i*5+3)%11))*1000000L};
        if(nanosleep(&delay,NULL)) return 3;
        anchor a=tick();
        phase_boundary(i);
#ifndef TEST_STUB
        begin_enabled=os_signpost_enabled(log)?1:0;
        if(mark){
            sid=os_signpost_id_generate(log);
            os_signpost_interval_begin(log,sid,"Pulse","token=%{public}s slot=%{public}u",argv[1],i);
        }
#endif
        for(unsigned j=0;j<4;j++) sum+=j<count?active_control():matched_decoy();
#ifndef TEST_STUB
        if(mark) os_signpost_interval_end(log,sid,"Pulse","token=%{public}s slot=%{public}u",argv[1],i);
        end_enabled=os_signpost_enabled(log)?1:0;
#endif
        anchor b=tick();
        if(sum!=UINT64_C(4999900000))return 4;
        printf("%s,%s,%ld,%u,%u,%u,%u,%" PRIu64 ",%d,%d,%" PRIu64 ","
               "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
               ORIGIN,argv[1],(long)getpid(),i,code,count,mark,sid,begin_enabled,end_enabled,
               sum,a.lo,a.wall,a.hi,b.lo,b.wall,b.hi);
        if(fflush(stdout))return 5;
    }
    phase_boundary(8);
    return 0;
}
