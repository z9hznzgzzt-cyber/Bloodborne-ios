#ifndef BBIOS_LIVE_COMPUTE_METAL_H
#define BBIOS_LIVE_COMPUTE_METAL_H

#include "bbios/gnm_compute_queue.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Install the Metal compute and graphics executors after the guest's HLE has been reset. */
void bbios_gpu_start_live_compute(const char *documents);

/* Execute a single GNM compute dispatch (upload or buffer fill) on Metal. */
bool bbios_gpu_metal_run_compute_dispatch(
    void                            *context,
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *state
);

#ifdef __cplusplus
}
#endif
#endif
