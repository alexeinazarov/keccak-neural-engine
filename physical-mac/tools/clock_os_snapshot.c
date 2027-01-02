/* Optional host-clock observation. Compile each route against public SDK
 * declarations ONLY. No runtime symbol lookup, clock writes or log collection. */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(OBSERVE_NTP) && !defined(OBSERVE_SYSCTL)
#include <sys/timex.h>
#elif defined(OBSERVE_SYSCTL) && !defined(OBSERVE_NTP)
#include <sys/types.h>
#include <sys/sysctl.h>
#else
#error "select exactly one read-only route"
#endif

static const char *failure(int error) {
    if (error == EACCES || error == EPERM) return "ACCESS_DENIED";
    if (error == ENOENT) return "NOT_EXPOSED";
    if (error == ENOSYS || error == ENOTSUP) return "NOT_SUPPORTED";
    return "UNREADABLE";
}

int main(void) {
#if defined(OBSERVE_NTP)
    struct timex value;
    memset(&value, 0, sizeof value);
    value.modes = 0; /* query ONLY; no mode flag, including no status or offset write */
    const int result = ntp_adjtime(&value);
    if (result < 0) {
        printf("ERROR %s\n", failure(errno));
        return 0;
    }
    /* A nonnegative TIME_* return is a clock state, not proof of sync. */
    const char *unit = "UNKNOWN";
#ifdef STA_NANO
    unit = (value.status & STA_NANO) ? "NANOSECONDS" : "MICROSECONDS";
#endif
    const char *unsync = "U", *clockerr = "U";
#ifdef STA_UNSYNC
    unsync = (value.status & STA_UNSYNC) ? "1" : "0";
#endif
#ifdef STA_CLOCKERR
    clockerr = (value.status & STA_CLOCKERR) ? "1" : "0";
#endif
    printf("OK %d %" PRId64 " %" PRId64 " %" PRIu32 " %s %s %s\n",
           result, (int64_t)value.offset, (int64_t)value.freq,
           (uint32_t)value.status, unit, unsync, clockerr);
#elif defined(OBSERVE_SYSCTL)
    int value = 0;
    size_t size = sizeof value;
    /* Query ONE named host-global setting. newp=NULL,newlen=0: never write. */
    if (sysctlbyname("kern.log_clock_adjustments", &value, &size, NULL, 0) != 0) {
        printf("ERROR %s\n", failure(errno));
        return 0;
    }
    if (size != sizeof value || (value != 0 && value != 1)) {
        puts("ERROR UNRECOGNIZED_VALUE");
        return 0;
    }
    printf("OK %d\n",value);
#endif
    return 0;
}
