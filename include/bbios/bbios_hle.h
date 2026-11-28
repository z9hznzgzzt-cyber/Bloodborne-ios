#ifndef BBIOS_HLE_H
#define BBIOS_HLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bbios/aot_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Orbis System V AMD64 <-> Host ARM64 HLE Symbol, Universal 701-NID Bridge & Call Trace
 * Target: Bloodborne v1.09 (CUSA03173) on iPhone Air (A19 Pro, 12 GB RAM, Zero-JIT).
 *
 * PS4 eboot.bin passes up to 6 integer/pointer arguments in:
 *   RDI, RSI, RDX, RCX, R8, R9
 * and returns 64-bit status/values in RAX (floating-point in XMM0..XMM7 -> XMM0).
 *
 * Registering or auto-stubbing an HLE handler maps an authentic 11-character Orbis NID
 * (SHA-1 + Orbis salt) to a synthetic guest trampoline RIP in [BBIOS_HLE_TRAMPOLINE_BASE, ...)
 * so guest CALL / JMP [GOT] instructions dispatch cleanly into native ARM64 C17 handlers.
 */

#define BBIOS_HLE_TRAMPOLINE_BASE 0x00007FFF00000000ULL
#define BBIOS_HLE_TRAMPOLINE_STEP 0x10ULL

/* Common PS4 Orbis Kernel / Subsystem Error Codes */
#define BBIOS_ORBIS_OK                    0ULL
#define BBIOS_ORBIS_ERROR_ENOENT          0x80020002ULL
#define BBIOS_ORBIS_ERROR_ESRCH           0x80020003ULL
#define BBIOS_ORBIS_ERROR_EBADF           0x80020009ULL
#define BBIOS_ORBIS_ERROR_ENOMEM          0x8002000CULL
#define BBIOS_ORBIS_ERROR_EACCES          0x8002000DULL
#define BBIOS_ORBIS_ERROR_EBUSY           0x80020010ULL
#define BBIOS_ORBIS_ERROR_EEXIST          0x80020011ULL
#define BBIOS_ORBIS_ERROR_EINVAL          0x80020016ULL
#define BBIOS_ORBIS_ERROR_EMFILE          0x80020018ULL
#define BBIOS_ORBIS_ERROR_EAGAIN          0x80020023ULL
#define BBIOS_ORBIS_ERROR_ETIMEDOUT       0x8002003CULL

typedef uint64_t (*bbios_hle_thunk_fn_t)(
    uint64_t arg0_rdi,
    uint64_t arg1_rsi,
    uint64_t arg2_rdx,
    uint64_t arg3_rcx,
    uint64_t arg4_r8,
    uint64_t arg5_r9,
    bbios_x64_context_t *ctx
);

typedef struct bbios_hle_symbol {
    const char          *module_name;
    const char          *nid;
    const char          *debug_name;
    uint64_t             trampoline_rip;
    bbios_hle_thunk_fn_t handler;
} bbios_hle_symbol_t;

typedef struct bbios_hle_trace_entry {
    const char *module_name;
    const char *nid;
    const char *debug_name;
    uint64_t    call_count;
    uint64_t    first_arg0;
} bbios_hle_trace_entry_t;

typedef struct bbios_pad_state {
    uint32_t buttons;
    uint8_t  left_x;
    uint8_t  left_y;
    uint8_t  right_x;
    uint8_t  right_y;
    uint8_t  l2_analog;
    uint8_t  r2_analog;
    bool     connected;
} bbios_pad_state_t;

typedef void (*bbios_guest_thread_runner_fn_t)(bbios_x64_context_t *thread_ctx);
typedef int  (*bbios_guest_compar_runner_fn_t)(
    bbios_x64_context_t *ctx,
    uint64_t             compar_rip,
    uint64_t             elem_a_ptr,
    uint64_t             elem_b_ptr
);

void                            bbios_hle_init(const char *ios_documents_dir);

/* Write within a live GPU-visible guest mapping. */
bool bbios_hle_gpu_write(uint64_t address, const void *data, size_t bytes);
bool bbios_hle_gpu_signal(uint64_t address, uint64_t value, size_t bytes);
uint64_t                        bbios_hle_register_nid(const char *module_name, const char *nid, const char *debug_name, bbios_hle_thunk_fn_t fn);
uint64_t                        bbios_hle_lookup_nid(const char *module_name, const char *nid);
uint64_t                        bbios_hle_resolve_or_stub_nid(const char *module_name, const char *nid);
bool                            bbios_hle_try_dispatch(bbios_x64_context_t *ctx);

size_t                          bbios_hle_get_symbol_count(void);
const bbios_hle_symbol_t       *bbios_hle_get_symbol_at(size_t index);

/* Chronological First-Call Telemetry & Boot Milestone Inspection */
size_t                          bbios_hle_get_unique_called_count(void);
const bbios_hle_trace_entry_t  *bbios_hle_get_unique_called_at(size_t idx);
bool                            bbios_hle_reached_video_or_gnm(void);

const char                     *bbios_hle_get_dvdroot_path(void);
const char                     *bbios_hle_get_savedata_path(void);
const char                     *bbios_hle_get_documents_path(void);
int                             bbios_hle_translate_orbis_path(const char *orbis_path, char *out_host_path, size_t out_size);

typedef struct bbios_gnm_compute_queue {
    uint64_t ring_address;
    uint64_t read_address;
    uint32_t ring_words;
} bbios_gnm_compute_queue_t;

bool bbios_hle_get_compute_queue(uint32_t queue_id, bbios_gnm_compute_queue_t *out_queue);
typedef void (*bbios_gnm_compute_notify_fn)(uint32_t queue_id, uint32_t next_word);
void bbios_hle_set_compute_queue_notifier(bbios_gnm_compute_notify_fn notify);

typedef struct bbios_videoout_buffer_info {
    uint64_t address;
    uint32_t pixel_format;
    uint32_t tiling_mode;
    uint32_t aspect_ratio;
    uint32_t width;
    uint32_t height;
    uint32_t pitch_in_pixel;
    uint32_t option;
    int32_t  group_index;
} bbios_videoout_buffer_info_t;

typedef struct bbios_gnm_flip_request {
    bool     has_flip;
    uint32_t video_handle;
    int32_t  buffer_index;
    uint32_t flip_mode;
    int64_t  flip_arg;
} bbios_gnm_flip_request_t;

/*
 * Return values for bbios_gnm_gfx_submit_fn:
 *   < 0 : invalid command buffer / error
 *     0 : command buffer validated / queued, wait still pending (do not publish flip yet)
 *     1 : command buffer and draw work completed synchronously (publish flip & EOP labels)
 */
typedef int (*bbios_gnm_gfx_submit_fn)(
    uint32_t                        count,
    const void *const              *dcb_ptrs,
    const uint32_t                 *dcb_sizes_bytes,
    const void *const              *ccb_ptrs,
    const uint32_t                 *ccb_sizes_bytes,
    const bbios_gnm_flip_request_t *flip_req
);

void bbios_hle_set_graphics_submit_handler(bbios_gnm_gfx_submit_fn handler);
bool bbios_hle_get_videoout_buffer(int32_t buffer_index, bbios_videoout_buffer_info_t *out_info);
int  bbios_hle_complete_videoout_flip(uint32_t video_handle, int32_t buffer_index, int64_t flip_arg);
void bbios_hle_retire_dcb_fences(uint32_t count, const void *const *dcb_ptrs, const uint32_t *dcb_sizes_bytes);

/* Lock-free atomic DualShock 4 / GameController / Touch Overlay bridge callable from Swift */
void                            bbios_hle_set_pad_state(
    uint32_t buttons,
    uint8_t  left_x,
    uint8_t  left_y,
    uint8_t  right_x,
    uint8_t  right_y,
    uint8_t  l2_analog,
    uint8_t  r2_analog
);
void                            bbios_hle_get_pad_state(bbios_pad_state_t *out_state);

/* Optional hooks for spawning guest threads and invoking guest comparator callbacks (qsort/bsearch) */
void                            bbios_hle_set_guest_thread_runner(bbios_guest_thread_runner_fn_t runner);
void                            bbios_hle_set_guest_compar_runner(bbios_guest_compar_runner_fn_t runner);
void                            bbios_hle_set_boot_logger(void (*logger)(const char *));
int                             bbios_hle_find_game_root(const char *documents, char *out_path, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_HLE_H */
