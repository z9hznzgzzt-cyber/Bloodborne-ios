#ifndef BBIOS_GNM_COMPUTE_QUEUE_H
#define BBIOS_GNM_COMPUTE_QUEUE_H

#include "bbios/gnm_pm4.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bbios_pm4_compute_ops {
    bool (*read)(void *context, uint64_t address, void *destination, size_t bytes);
    /* A successful dispatch must make its writes visible before returning. */
    bool (*dispatch)(void *context, const bbios_pm4_dispatch_t *dispatch,
                     const bbios_pm4_compute_state_t *registers);
    bool (*release)(void *context, uint64_t address, uint64_t value, size_t bytes, uint32_t interrupt);
} bbios_pm4_compute_ops_t;

typedef struct bbios_pm4_compute_queue {
    bbios_pm4_compute_state_t registers;
    uint32_t cursor;
    uint32_t failed_opcode;
    uint32_t packet_control;
    bool failed;
} bbios_pm4_compute_queue_t;

/* Serialize calls per queue. A failed queue must be unmapped before reuse. */
bool bbios_pm4_execute_compute_queue(
    bbios_pm4_compute_queue_t *queue, uint64_t ring, uint32_t ring_words, uint32_t published,
    const bbios_pm4_compute_ops_t *ops, void *context);

#ifdef __cplusplus
}
#endif

#endif
