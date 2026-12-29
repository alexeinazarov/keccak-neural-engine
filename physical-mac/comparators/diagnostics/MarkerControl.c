/* Public os_signpost API, fixed synthetic events plus independent arithmetic.
 * A successful program does NOT establish marker delivery or trace coverage. */
#include <os/log.h>
#include <os/signpost.h>
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include <time.h>
int main(void) {
    os_log_t log = os_log_create("org.keccak.research.diagnostic", "MarkerControl");
    if (!log) return 2;
    int enabled_before = os_signpost_enabled(log) ? 1 : 0;
    volatile uint64_t sum = 0;
    for (uint32_t j=0; j<8; ++j) {
        os_signpost_id_t sid = os_signpost_id_generate(log);
        os_signpost_interval_begin(log,sid,"SyntheticMarker","sequence=%{public}u",j);
        for (uint32_t i=0; i<10000; ++i) sum += j*UINT64_C(10000)+i;
        os_signpost_interval_end(log,sid,"SyntheticMarker","sequence=%{public}u",j);
    }
    if (sum != UINT64_C(3199960000)) return 3;
    int enabled_after = os_signpost_enabled(log) ? 1 : 0;
    printf("{\"schema\":\"marker-control/1\",\"expected_intervals\":8,\"enabled_before\":%d,\"enabled_after\":%d,\"sum\":%" PRIu64 ",\"status\":\"exact_cpu_control; collection not observed\"}\n",enabled_before,enabled_after,sum);
    return 0;
}
