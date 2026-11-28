#include "bbios/gnm_compute_queue.h"

#include <stdlib.h>

enum { max_indirect_depth = 4, max_submission_words = 1024 * 1024 };

typedef struct compute_submission {
    bbios_pm4_compute_queue_t *queue;
    const bbios_pm4_compute_ops_t *ops;
    void *context;
    size_t remaining;
} compute_submission_t;

static size_t packet_length(uint32_t header) {
    if (header >> 30 == 2) return 1;
    if (header >> 30 == 3) return ((header >> 16) & 0x3fffU) + 2;
    return 0;
}

static bool read_words(const compute_submission_t *submission, uint64_t address,
                       uint32_t *words, size_t count) {
    const size_t bytes = count * sizeof(*words);
    return address != 0 && address <= UINT64_MAX - bytes &&
        submission->ops->read(submission->context, address, words, bytes);
}

static bool execute_packet(compute_submission_t *submission, const uint32_t *words,
                           size_t count, unsigned depth);

static bool execute_indirect(compute_submission_t *submission, const uint32_t *packet,
                             size_t packet_words, unsigned depth) {
    if (packet_words != 4 || depth == max_indirect_depth) return false;
    const uint64_t address = ((uint64_t)(packet[2] & 0xffffU) << 32) | (packet[1] & ~3U);
    const size_t count = packet[3] & 0xfffffU;
    if (!count || count > submission->remaining) return false;
    uint32_t *words = malloc(count * sizeof(*words));
    if (!words) return false;
    bool valid = read_words(submission, address, words, count);
    for (size_t offset = 0; valid && offset < count;) {
        const size_t length = packet_length(words[offset]);
        valid = length != 0 && length <= count - offset &&
            execute_packet(submission, words + offset, length, depth + 1);
        offset += length;
    }
    free(words);
    return valid;
}

static bool execute_packet(compute_submission_t *submission, const uint32_t *words,
                           size_t count, unsigned depth) {
    if (count > submission->remaining) return false;
    submission->remaining -= count;
    if (words[0] >> 30 == 2) return true;
    const uint32_t opcode = (words[0] >> 8) & 0xffU;
    submission->queue->failed_opcode = opcode;
    submission->queue->packet_control = 0;
    if (words[0] & 1U) return false; /* Predicated packets need predicate state. */
    switch (opcode) {
        case 0x10: /* NOP */
        case 0x58: /* ACQUIRE_MEM */
            return true;
        case 0x3f: /* INDIRECT_BUFFER */
            return execute_indirect(submission, words, count, depth);
        case 0x76: /* SET_SH_REG */
            if (count < 3 || (words[1] & 0xffff0000U)) return false;
            bbios_pm4_compute_set_registers(&submission->queue->registers, words, count);
            return true;
        case 0x15: { /* DISPATCH_DIRECT */
            bbios_pm4_dispatch_t dispatch;
            return bbios_pm4_compute_decode_dispatch(&submission->queue->registers, words, count, &dispatch) &&
                (!(dispatch.initiator & 1U) ||
                 submission->ops->dispatch(submission->context, &dispatch, &submission->queue->registers));
        }
        case 0x49: { /* RELEASE_MEM, immediate to memory. */
            if (count != 7) return false;
            submission->queue->packet_control = words[2];
            const uint32_t data_select = words[2] >> 29;
            if ((data_select != 1 && data_select != 2) || (words[2] & 0x00030000U)) return false;
            const size_t bytes = data_select == 1 ? sizeof(uint32_t) : sizeof(uint64_t);
            const uint64_t address = ((uint64_t)words[4] << 32) | words[3];
            const uint64_t value = ((uint64_t)(data_select == 2 ? words[6] : 0) << 32) | words[5];
            return address != 0 && (address & (bytes - 1U)) == 0 &&
                submission->ops->release(submission->context, address, value, bytes, (words[2] >> 24) & 7U);
        }
        default:
            return false;
    }
}

bool bbios_pm4_execute_compute_queue(
    bbios_pm4_compute_queue_t *queue, uint64_t ring, uint32_t ring_words, uint32_t published,
    const bbios_pm4_compute_ops_t *ops, void *context
) {
    if (!queue || queue->failed || !ring || !ops || !ops->read || !ops->dispatch || !ops->release ||
        !ring_words || (ring_words & (ring_words - 1U)) || ring_words > max_submission_words ||
        queue->cursor >= ring_words || published >= ring_words ||
        ring > UINT64_MAX - (uint64_t)ring_words * sizeof(uint32_t)) return false;
    const uint32_t mask = ring_words - 1U;
    const uint32_t available = (published - queue->cursor) & mask;
    if (!available) return true;

    uint32_t *words = malloc(available * sizeof(*words));
    if (!words) return false;
    const uint32_t until_wrap = ring_words - queue->cursor;
    const uint32_t first = available < until_wrap ? available : until_wrap;
    compute_submission_t submission = {queue, ops, context, max_submission_words};
    bool valid = read_words(&submission, ring + (uint64_t)queue->cursor * sizeof(*words), words, first);
    if (valid && first < available) valid = read_words(&submission, ring, words + first, available - first);
    for (size_t offset = 0; valid && offset < available;) {
        const size_t length = packet_length(words[offset]);
        if (length > available - offset) break; /* Leave a partial packet for the next publication. */
        valid = length != 0 && execute_packet(&submission, words + offset, length, 0);
        if (valid) queue->cursor = (queue->cursor + (uint32_t)length) & mask;
        offset += length;
    }
    free(words);
    if (!valid) queue->failed = true; /* Avoid repeating dispatches from an incomplete indirect buffer. */
    return valid;
}
