#ifndef BBIOS_GNM_PM4_H
#define BBIOS_GNM_PM4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bbios_pm4_stats {
    size_t packets;
    size_t barriers;
} bbios_pm4_stats_t;

typedef enum bbios_pm4_wait_result {
    BBIOS_PM4_WAIT_INVALID,
    BBIOS_PM4_WAIT_UNSUPPORTED,
    BBIOS_PM4_WAIT_UNAVAILABLE,
    BBIOS_PM4_WAIT_PENDING,
    BBIOS_PM4_WAIT_READY
} bbios_pm4_wait_result_t;

typedef bool (*bbios_pm4_read_word_fn)(void *context, bool memory, uint64_t address, uint32_t *value);

/* Compute registers in the SET_SH_REG address space, including USER_DATA. */
enum { BBIOS_PM4_COMPUTE_REG_BASE = 0x200, BBIOS_PM4_COMPUTE_REG_END = 0x250 };
typedef struct bbios_pm4_compute_state {
    uint32_t registers[BBIOS_PM4_COMPUTE_REG_END - BBIOS_PM4_COMPUTE_REG_BASE];
} bbios_pm4_compute_state_t;

typedef struct bbios_pm4_dispatch {
    uint64_t program_address;
    uint32_t groups[3];
    uint32_t threads[3];
    uint32_t initiator;
} bbios_pm4_dispatch_t;

/* The caller validates packet framing before passing a packet here. */
static inline void bbios_pm4_compute_set_registers(
    bbios_pm4_compute_state_t *state, const uint32_t *packet, size_t words
) {
    if (words < 3) return;
    const uint32_t first = packet[1] & 0xffffU;
    for (size_t i = 2; i < words; ++i) {
        const size_t reg = first + (i - 2);
        if (reg >= BBIOS_PM4_COMPUTE_REG_END) break;
        if (reg >= BBIOS_PM4_COMPUTE_REG_BASE) {
            state->registers[reg - BBIOS_PM4_COMPUTE_REG_BASE] = packet[i];
        }
    }
}

static inline bool bbios_pm4_compute_decode_dispatch(
    const bbios_pm4_compute_state_t *state, const uint32_t *packet, size_t words,
    bbios_pm4_dispatch_t *dispatch
) {
    if (words != 5) return false;
    const uint32_t *regs = state->registers;
    const uint64_t program = ((uint64_t)(regs[0x0d] & 0xffU) << 32) | regs[0x0c];
    dispatch->program_address = program << 8;
    dispatch->initiator = packet[4];
    for (size_t axis = 0; axis < 3; ++axis) {
        dispatch->groups[axis] = packet[1 + axis];
        dispatch->threads[axis] = regs[0x07 + axis] & 0x3ffU;
    }
    return true;
}

/* Evaluate one poll. The command processor must leave a pending wait at the current packet. */
static inline bbios_pm4_wait_result_t bbios_pm4_poll_wait_reg_mem(
    const uint32_t *packet, size_t words, bbios_pm4_read_word_fn read_word, void *context
) {
    if (!packet || words != 7 || packet[0] >> 30 != 3 ||
        ((packet[0] >> 16) & 0x3fffU) != 5 || ((packet[0] >> 8) & 0xffU) != 0x3c) {
        return BBIOS_PM4_WAIT_INVALID;
    }
    const uint32_t control = packet[1];
    const uint32_t function = control & 7U;
    if (((control >> 6) & 3U) != 0 || function == 7) return BBIOS_PM4_WAIT_UNSUPPORTED;
    if (function == 0) return BBIOS_PM4_WAIT_READY;

    const bool memory = (control & (1U << 4)) != 0;
    if (memory && (packet[2] & 3U) != 0) return BBIOS_PM4_WAIT_UNSUPPORTED;
    const uint64_t address = memory
        ? ((uint64_t)packet[3] << 32) | (packet[2] & ~3U)
        : packet[2] & 0xffffU;
    uint32_t value;
    if (!read_word || !read_word(context, memory, address, &value)) return BBIOS_PM4_WAIT_UNAVAILABLE;
    value &= packet[5];
    const uint32_t reference = packet[4];
    bool ready;
    switch (function) {
        case 1: ready = value < reference; break;
        case 2: ready = value <= reference; break;
        case 3: ready = value == reference; break;
        case 4: ready = value != reference; break;
        case 5: ready = value >= reference; break;
        case 6: ready = value > reference; break;
        default: return BBIOS_PM4_WAIT_UNSUPPORTED;
    }
    return ready ? BBIOS_PM4_WAIT_READY : BBIOS_PM4_WAIT_PENDING;
}

static inline const char *bbios_pm4_wait_result_name(bbios_pm4_wait_result_t result) {
    switch (result) {
        case BBIOS_PM4_WAIT_INVALID: return "invalid";
        case BBIOS_PM4_WAIT_UNSUPPORTED: return "unsupported";
        case BBIOS_PM4_WAIT_UNAVAILABLE: return "unavailable";
        case BBIOS_PM4_WAIT_PENDING: return "pending";
        case BBIOS_PM4_WAIT_READY: return "ready";
    }
    return "unknown";
}

/* Check packet framing without executing commands or following indirect buffers. */
static inline bool bbios_gnm_scan_pm4(
    const uint32_t *words, size_t word_count, bbios_pm4_stats_t *stats
) {
    if (!stats) return false;
    if (!words && word_count != 0) return false;
    bbios_pm4_stats_t current = {0, 0};
    for (size_t i = 0; i < word_count;) {
        const uint32_t header = words[i];
        const uint32_t type = header >> 30;
        if (type == 3) {
            const size_t packet_words = ((header >> 16) & 0x3fffU) + 2U;
            if (packet_words > word_count - i) return false;
            const uint32_t opcode = (header >> 8) & 0xffU;
            if (opcode == 0x43 || opcode == 0x46 || opcode == 0x47 || opcode == 0x58) {
                ++current.barriers;
            }
            i += packet_words;
        } else if (type == 2) {
            ++i;
        } else {
            return false;
        }
        ++current.packets;
    }
    *stats = current;
    return true;
}

static inline bool bbios_gnm_scan_buffers(
    uint32_t count, const void *const *buffers, const uint32_t *sizes,
    bbios_pm4_stats_t *stats
) {
    if (!stats) return false;
    if (count && (!buffers || !sizes)) return false;
    bbios_pm4_stats_t total = {0, 0};
    for (uint32_t i = 0; i < count; ++i) {
        if (sizes[i] == 0) continue;
        if ((uintptr_t)buffers[i] % sizeof(uint32_t) || sizes[i] % sizeof(uint32_t)) return false;
        bbios_pm4_stats_t current;
        if (!bbios_gnm_scan_pm4((const uint32_t *)buffers[i], sizes[i] / sizeof(uint32_t), &current)) {
            return false;
        }
        total.packets += current.packets;
        total.barriers += current.barriers;
    }
    *stats = total;
    return true;
}

#ifdef __cplusplus
}
#endif

#endif
