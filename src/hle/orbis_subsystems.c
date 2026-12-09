#include "orbis_hle_internal.h"
#if defined(BBIOS_HAS_METAL_BACKEND)
#include "bbios/bbios_gpu_metal.h"
#endif
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
#include "bbios/bbgpu_ios_bridge.h"
#endif

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif

/*
 * Orbis High-Level Subsystems for Bloodborne-iOS:
 *  - libScePad           : Lock-free atomic DualShock 4 state updated by Swift UI / GameController
 *  - libSceSystemService : Splash screen & lifecycle status
 *  - libSceUserService   : Primary Hunter profile (userId = 1)
 *  - libSceSaveData      : Save data mount routing to `<Documents>/saves/CUSA03173`
 *  - libSceAudioOut      : 48 kHz PCM port management & non-blocking output pacing
 *  - libSceVideoOut / Gnm: Bootstrap display/command-submission stubs
 */

#define BBIOS_DEFAULT_USER_ID                  1
#define BBIOS_PAD_HANDLE_PRIMARY               1
#define BBIOS_SYSTEM_SERVICE_ERROR_PARAMETER   0x80A10003ULL
#define BBIOS_SYSTEM_SERVICE_ERROR_NO_EVENT    0x80A10006ULL
#define BBIOS_USER_SERVICE_ERROR_INVALID_ARG   0x80960005ULL
#define BBIOS_USER_SERVICE_ERROR_NO_EVENT      0x80960007ULL
#define BBIOS_USER_SERVICE_ERROR_BUFFER_SHORT  0x8096000AULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_VALUE    0x80290001ULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS  0x80290002ULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_FORMAT   0x80290003ULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE   0x80290009ULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_EQUEUE   0x8029000CULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX    0x8029000DULL
#define BBIOS_VIDEO_OUT_ERROR_NO_EMPTY_SLOT    0x8029000FULL
#define BBIOS_VIDEO_OUT_ERROR_SLOT_OCCUPIED    0x80290010ULL
#define BBIOS_VIDEO_OUT_ERROR_INVALID_EVENT    0x8029001AULL
#define BBIOS_NET_CTL_ERROR_NOT_CONNECTED      0x80412108ULL
#define BBIOS_NP_ERROR_SIGNED_OUT              0x80550006ULL
#define BBIOS_HTTP_ERROR_NETWORK               0x80431063ULL
#define BBIOS_MAX_AUDIO_PORTS                  8
#define BBIOS_MAX_VIDEOOUT_BUFFERS             16
#define BBIOS_MAX_VIDEOOUT_GROUPS              4
#define BBIOS_VIDEOOUT_EVENT_FLIP              0x06ULL
#define BBIOS_VIDEOOUT_EVENT_VBLANK            0x07ULL
#define BBIOS_GNM_EVENT_GFX_EOP                0x40ULL

/* Authentic 120-byte PS4 Orbis ScePadData layout */
#pragma pack(push, 1)
typedef struct bbios_orbis_touch_point {
    uint16_t x;
    uint16_t y;
    uint8_t  id;
    uint8_t  reserve[3];
} bbios_orbis_touch_point_t;

typedef struct bbios_orbis_touch_data {
    uint8_t                   touch_num;
    uint8_t                   reserve[3];
    uint32_t                  reserve1;
    bbios_orbis_touch_point_t touch[2];
} bbios_orbis_touch_data_t;

typedef struct bbios_orbis_pad_data {
    uint32_t                 buttons;          /* 0x00 */
    uint8_t                  left_stick_x;     /* 0x04 (0x80 = neutral) */
    uint8_t                  left_stick_y;     /* 0x05 (0x80 = neutral) */
    uint8_t                  right_stick_x;    /* 0x06 (0x80 = neutral) */
    uint8_t                  right_stick_y;    /* 0x07 (0x80 = neutral) */
    uint8_t                  analog_l2;        /* 0x08 */
    uint8_t                  analog_r2;        /* 0x09 */
    uint16_t                 padding;          /* 0x0A */
    float                    orientation[4];   /* 0x0C (x, y, z, w quaternion) */
    float                    acceleration[3];  /* 0x1C */
    float                    angular_vel[3];   /* 0x28 */
    bbios_orbis_touch_data_t touch_data;       /* 0x34 (24 bytes) */
    uint8_t                  connected;        /* 0x4C */
    uint8_t                  pad_align[3];     /* 0x4D */
    uint64_t                 timestamp;        /* 0x50 */
    uint8_t                  ext_data[16];     /* 0x58 */
    uint8_t                  connected_count;  /* 0x68 */
    uint8_t                  device_unique[15];/* 0x69 .. 0x77 */
} bbios_orbis_pad_data_t;

typedef struct bbios_savedata_mount_result {
    char     mount_point[16]; /* +0x00: e.g. "/savedata0" */
    uint64_t required_blocks; /* +0x10 */
    uint32_t mount_status;    /* +0x18 */
    uint32_t unused;          /* +0x1C */
    uint8_t  reserved[32];    /* +0x20 */
} bbios_savedata_mount_result_t;
#pragma pack(pop)

_Static_assert(sizeof(bbios_orbis_pad_data_t) == 120, "Orbis ScePadData must be 120 bytes");
_Static_assert(sizeof(bbios_savedata_mount_result_t) == 64, "Orbis SceSaveDataMountResult must be 64 bytes");
_Static_assert(offsetof(bbios_savedata_mount_result_t, mount_status) == 0x18, "Orbis SceSaveDataMountResult mountStatus must be at +0x18");

/*
 * Packed atomic controller state shared between Swift UI (@MainActor) and guest x86-64 thread:
 *   g_pad_buttons_atomic : 32-bit OrbisPadButtons bitmask
 *   g_pad_axes_atomic    : lx | (ly<<8) | (rx<<16) | (ry<<24) | (l2<<32) | (r2<<40) | (connected<<48)
 */
#define BBIOS_PACK_PAD_AXES(lx, ly, rx, ry, l2, r2, conn) \
    (((uint64_t)(lx))               | \
     ((uint64_t)(ly) << 8)          | \
     ((uint64_t)(rx) << 16)         | \
     ((uint64_t)(ry) << 24)         | \
     ((uint64_t)(l2) << 32)         | \
     ((uint64_t)(r2) << 40)         | \
     ((uint64_t)((conn) ? 1 : 0) << 48))

static atomic_uint_least32_t g_pad_buttons_atomic = 0U;
static atomic_uint_least64_t g_pad_axes_atomic =
    BBIOS_PACK_PAD_AXES(0x80U, 0x80U, 0x80U, 0x80U, 0x00U, 0x00U, 1);

typedef struct bbios_audio_port {
    bool     in_use;
    uint32_t grain_samples;
    uint32_t sample_rate;
    uint64_t total_frames_submitted;
} bbios_audio_port_t;

static bbios_audio_port_t g_audio_ports[BBIOS_MAX_AUDIO_PORTS];
static bool               g_splash_hidden       = false;
static bool               g_savedata_mounted    = false;
static atomic_bool        g_user_login_pending  = true;
static atomic_uint        g_net_next_handle     = 1U;
static _Thread_local int32_t g_net_errno_slot   = 0;
static atomic_flag        g_compute_queue_lock  = ATOMIC_FLAG_INIT;
static bbios_gnm_compute_queue_t g_compute_queues[64];
static _Atomic(bbios_gnm_compute_notify_fn) g_compute_notify;
static _Atomic(bbios_gnm_gfx_submit_fn)     g_gfx_submit_handler;

#define BBIOS_SUBSYS_MAX_BOOT_LOGS 24U

enum {
    BBIOS_SUBSYS_LOG_PAD_INIT = 0,
    BBIOS_SUBSYS_LOG_PAD_OPEN,
    BBIOS_SUBSYS_LOG_SYS_HIDE_SPLASH,
    BBIOS_SUBSYS_LOG_SYS_GET_STATUS,
    BBIOS_SUBSYS_LOG_SYS_PARAM_INT,
    BBIOS_SUBSYS_LOG_USER_INIT,
    BBIOS_SUBSYS_LOG_USER_INITIAL,
    BBIOS_SUBSYS_LOG_USER_LOGIN_LIST,
    BBIOS_SUBSYS_LOG_USER_NAME,
    BBIOS_SUBSYS_LOG_USER_EVENT,
    BBIOS_SUBSYS_LOG_NET_CTL_STATE,
    BBIOS_SUBSYS_LOG_NP_STATE,
    BBIOS_SUBSYS_LOG_SAVEDATA_INIT,
    BBIOS_SUBSYS_LOG_SAVEDATA_MOUNT2,
    BBIOS_SUBSYS_LOG_SAVEDATA_SEARCH,
    BBIOS_SUBSYS_LOG_APP_CONTENT_INIT,
    BBIOS_SUBSYS_LOG_APP_CONTENT_PARAM,
    BBIOS_SUBSYS_LOG_PLAYGO_INIT,
    BBIOS_SUBSYS_LOG_PLAYGO_OPEN,
    BBIOS_SUBSYS_LOG_TROPHY_CONTEXT,
    BBIOS_SUBSYS_LOG_TROPHY_HANDLE,
    BBIOS_SUBSYS_LOG_TROPHY_REGISTER,
    BBIOS_SUBSYS_LOG_VIDEOOUT_OPEN,
    BBIOS_SUBSYS_LOG_AUDIOOUT_OPEN,
    BBIOS_SUBSYS_LOG_COUNT
};

static atomic_bool g_subsys_logged[BBIOS_SUBSYS_LOG_COUNT];
static atomic_uint g_subsys_log_total = 0U;

static bool subsys_should_log_once(unsigned slot) {
    if (slot >= BBIOS_SUBSYS_LOG_COUNT) return false;
    if (atomic_exchange_explicit(&g_subsys_logged[slot], true, memory_order_relaxed)) {
        return false;
    }
    unsigned prev = atomic_load_explicit(&g_subsys_log_total, memory_order_relaxed);
    while (prev < BBIOS_SUBSYS_MAX_BOOT_LOGS &&
           !atomic_compare_exchange_weak_explicit(
               &g_subsys_log_total, &prev, prev + 1U,
               memory_order_relaxed, memory_order_relaxed)) {
    }
    return prev < BBIOS_SUBSYS_MAX_BOOT_LOGS;
}

#pragma pack(push, 1)
typedef struct bbios_orbis_flip_status {
    uint64_t count;
    uint64_t process_time;
    uint64_t tsc;
    int64_t  flip_arg;
    uint64_t submit_tsc;
    uint64_t reserved0;
    int32_t  gc_queue_num;
    int32_t  flip_pending_num;
    int32_t  current_buffer;
    uint32_t reserved1;
} bbios_orbis_flip_status_t;

typedef struct bbios_orbis_vblank_status {
    uint64_t count;
    uint64_t process_time;
    uint64_t tsc;
    uint64_t reserved;
    uint8_t  flags;
    uint8_t  pad[7];
} bbios_orbis_vblank_status_t;

typedef struct bbios_orbis_kevent_view {
    uint64_t ident;
    int16_t  filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t  data;
    uint64_t udata;
} bbios_orbis_kevent_view_t;
#pragma pack(pop)

_Static_assert(sizeof(bbios_orbis_flip_status_t) == 64, "Orbis SceVideoOutFlipStatus must be 64 bytes");
_Static_assert(sizeof(bbios_orbis_vblank_status_t) == 40, "Orbis SceVideoOutVblankStatus must be 40 bytes");

typedef struct bbios_videoout_group {
    bool     occupied;
    uint32_t pixel_format;
    uint32_t tiling_mode;
    uint32_t aspect_ratio;
    uint32_t width;
    uint32_t height;
    uint32_t pitch_in_pixel;
    uint32_t option;
} bbios_videoout_group_t;

typedef struct bbios_videoout_slot {
    int32_t  group_index;
    uint64_t address;
} bbios_videoout_slot_t;

static atomic_flag               g_videoout_lock = ATOMIC_FLAG_INIT;
static bool                      g_videoout_open = false;
static uint32_t                  g_videoout_flip_rate = 0U;
static int32_t                   g_videoout_prev_buffer = -1;
static bbios_orbis_flip_status_t g_videoout_flip_status;
static bbios_videoout_group_t    g_videoout_groups[BBIOS_MAX_VIDEOOUT_GROUPS];
static bbios_videoout_slot_t     g_videoout_slots[BBIOS_MAX_VIDEOOUT_BUFFERS];
static uint64_t                  g_videoout_buffer_labels[BBIOS_MAX_VIDEOOUT_BUFFERS];

static void videoout_lock_acquire(void) {
    while (atomic_flag_test_and_set_explicit(&g_videoout_lock, memory_order_acquire)) {}
}

static void videoout_lock_release(void) {
    atomic_flag_clear_explicit(&g_videoout_lock, memory_order_release);
}

static void videoout_reset_port_locked(void) {
    g_videoout_open        = false;
    g_videoout_flip_rate   = 0U;
    g_videoout_prev_buffer = -1;
    memset(&g_videoout_flip_status, 0, sizeof(g_videoout_flip_status));
    g_videoout_flip_status.flip_arg       = -1;
    g_videoout_flip_status.current_buffer = -1;
    memset(g_videoout_groups, 0, sizeof(g_videoout_groups));
    memset(g_videoout_buffer_labels, 0, sizeof(g_videoout_buffer_labels));
    for (int i = 0; i < BBIOS_MAX_VIDEOOUT_BUFFERS; ++i) {
        g_videoout_slots[i].group_index = -1;
        g_videoout_slots[i].address     = 0ULL;
    }
}

void bbios_subsystems_reset(void) {
    atomic_store_explicit(&g_pad_buttons_atomic, 0U, memory_order_seq_cst);
    atomic_store_explicit(
        &g_pad_axes_atomic,
        BBIOS_PACK_PAD_AXES(0x80U, 0x80U, 0x80U, 0x80U, 0x00U, 0x00U, 1),
        memory_order_seq_cst
    );
    memset(g_audio_ports, 0, sizeof(g_audio_ports));
    while (atomic_flag_test_and_set_explicit(&g_compute_queue_lock, memory_order_acquire)) {}
    memset(g_compute_queues, 0, sizeof(g_compute_queues));
    atomic_store(&g_compute_notify, NULL);
    atomic_flag_clear_explicit(&g_compute_queue_lock, memory_order_release);
    atomic_store(&g_gfx_submit_handler, NULL);
    videoout_lock_acquire();
    videoout_reset_port_locked();
    videoout_lock_release();
    atomic_store(&g_user_login_pending, true);
    atomic_store(&g_net_next_handle, 1U);
    g_net_errno_slot   = 0;
    g_splash_hidden    = false;
    g_savedata_mounted = false;
    for (unsigned i = 0U; i < BBIOS_SUBSYS_LOG_COUNT; ++i) {
        atomic_store_explicit(&g_subsys_logged[i], false, memory_order_relaxed);
    }
    atomic_store_explicit(&g_subsys_log_total, 0U, memory_order_relaxed);
}

/* =========================================================================
 * 1. libScePad & Swift Atomic Input Bridge
 * ========================================================================= */

void bbios_hle_set_pad_state(
    uint32_t buttons,
    uint8_t  left_x,
    uint8_t  left_y,
    uint8_t  right_x,
    uint8_t  right_y,
    uint8_t  l2_analog,
    uint8_t  r2_analog
) {
    uint64_t axes = BBIOS_PACK_PAD_AXES(left_x, left_y, right_x, right_y, l2_analog, r2_analog, 1);
    atomic_store_explicit(&g_pad_axes_atomic, axes, memory_order_release);
    atomic_store_explicit(&g_pad_buttons_atomic, buttons, memory_order_release);
}

void bbios_hle_get_pad_state(bbios_pad_state_t *out_state) {
    if (!out_state) return;
    uint32_t buttons = atomic_load_explicit(&g_pad_buttons_atomic, memory_order_acquire);
    uint64_t axes    = atomic_load_explicit(&g_pad_axes_atomic, memory_order_acquire);

    out_state->buttons   = buttons;
    out_state->left_x    = (uint8_t)(axes & 0xFFULL);
    out_state->left_y    = (uint8_t)((axes >> 8) & 0xFFULL);
    out_state->right_x   = (uint8_t)((axes >> 16) & 0xFFULL);
    out_state->right_y   = (uint8_t)((axes >> 24) & 0xFFULL);
    out_state->l2_analog = (uint8_t)((axes >> 32) & 0xFFULL);
    out_state->r2_analog = (uint8_t)((axes >> 40) & 0xFFULL);
    out_state->connected = (((axes >> 48) & 1ULL) != 0);
}

uint64_t bbios_thunk_scePadInit(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_PAD_INIT)) {
        bbios_hle_boot_log("HLE | scePadInit | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePadOpen(
    uint64_t user_id, uint64_t type, uint64_t index,
    uint64_t param_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)param_ptr; (void)r8; (void)r9; (void)ctx;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_PAD_OPEN)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | scePadOpen | user=%d type=%u index=%u handle=%d",
                 (int32_t)user_id, (uint32_t)type, (uint32_t)index, BBIOS_PAD_HANDLE_PRIMARY);
        bbios_hle_boot_log(line);
    }
    return (uint64_t)BBIOS_PAD_HANDLE_PRIMARY;
}

uint64_t bbios_thunk_scePadClose(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)handle; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static void populate_orbis_pad_packet(bbios_orbis_pad_data_t *dst) {
    bbios_pad_state_t snap;
    bbios_hle_get_pad_state(&snap);

    memset(dst, 0, sizeof(*dst));
    dst->buttons         = snap.buttons;
    dst->left_stick_x    = snap.left_x;
    dst->left_stick_y    = snap.left_y;
    dst->right_stick_x   = snap.right_x;
    dst->right_stick_y   = snap.right_y;
    dst->analog_l2       = snap.l2_analog;
    dst->analog_r2       = snap.r2_analog;
    dst->orientation[3]  = 1.0f; /* Identity unit quaternion (w = 1.0f) */
    dst->acceleration[1] = 1.0f; /* 1g resting gravity */
    dst->connected       = snap.connected ? 1U : 0U;
    dst->timestamp       = bbios_orbis_monotonic_usec();
    dst->connected_count = 1U;
}

uint64_t bbios_thunk_scePadReadState(
    uint64_t handle, uint64_t data_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle <= 0 || data_ptr == 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    populate_orbis_pad_packet((bbios_orbis_pad_data_t *)(uintptr_t)data_ptr);
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePadRead(
    uint64_t handle, uint64_t data_ptr, uint64_t num,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle <= 0 || data_ptr == 0 || (int32_t)num <= 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    populate_orbis_pad_packet((bbios_orbis_pad_data_t *)(uintptr_t)data_ptr);
    return 1ULL; /* 1 packet read */
}

uint64_t bbios_thunk_scePadGetControllerInformation(
    uint64_t handle, uint64_t info_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle <= 0 || info_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    uint8_t *info = (uint8_t *)(uintptr_t)info_ptr;
    memset(info, 0, 20);
    /* pixelDensity = 44.86f, resolution x=1920, y=942, deadZoneLeft=13, deadZoneRight=13, connected=1 */
    uint16_t *res = (uint16_t *)(void *)(info + 4);
    res[0] = 1920;
    res[1] = 942;
    info[8]  = 13; /* deadZoneLeft */
    info[9]  = 13; /* deadZoneRight */
    info[11] = 1;  /* connectedCount */
    info[12] = 1;  /* connected */
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePadSetLightBar(
    uint64_t handle, uint64_t param_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)handle; (void)param_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePadResetLightBar(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)handle; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

/* =========================================================================
 * 2. libSceSystemService & libSceUserService
 * ========================================================================= */

uint64_t bbios_thunk_sceSystemServiceHideSplashScreen(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    g_splash_hidden = true;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SYS_HIDE_SPLASH)) {
        bbios_hle_boot_log("HLE | sceSystemServiceHideSplashScreen | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSystemServiceGetStatus(
    uint64_t status_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) {
        if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SYS_GET_STATUS)) {
            char line[128];
            snprintf(line, sizeof(line), "HLE | sceSystemServiceGetStatus | status=0x%08x splash=%u",
                     (uint32_t)BBIOS_ORBIS_ERROR_EINVAL, g_splash_hidden ? 1U : 0U);
            bbios_hle_boot_log(line);
        }
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    uint8_t *st = (uint8_t *)(uintptr_t)status_ptr;
    /* SceSystemServiceStatus is 8 bytes on SDK 2.x (eventNum + 4 status bools); avoid stack overrun. */
    memset(st, 0, 8);
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SYS_GET_STATUS)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceSystemServiceGetStatus | status=0x00000000 splash=%u",
                 g_splash_hidden ? 1U : 0U);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSystemServiceReceiveEvent(
    uint64_t event_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)event_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_SYSTEM_SERVICE_ERROR_NO_EVENT;
}

uint64_t bbios_thunk_sceUserServiceInitialize(
    uint64_t params_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)params_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_INIT)) {
        bbios_hle_boot_log("HLE | sceUserServiceInitialize | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceUserServiceGetInitialUser(
    uint64_t out_user_id_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_user_id_ptr == 0) {
        if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_INITIAL)) {
            char line[128];
            snprintf(line, sizeof(line), "HLE | sceUserServiceGetInitialUser | status=0x%08x",
                     (uint32_t)BBIOS_ORBIS_ERROR_EINVAL);
            bbios_hle_boot_log(line);
        }
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    *(int32_t *)(uintptr_t)out_user_id_ptr = BBIOS_DEFAULT_USER_ID;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_INITIAL)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceUserServiceGetInitialUser | status=0x00000000 user=%d",
                 BBIOS_DEFAULT_USER_ID);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceUserServiceGetLoginUserIdList(
    uint64_t list_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (list_ptr == 0) return BBIOS_USER_SERVICE_ERROR_INVALID_ARG;
    int32_t *ids = (int32_t *)(uintptr_t)list_ptr;
    ids[0] = BBIOS_DEFAULT_USER_ID;
    ids[1] = -1;
    ids[2] = -1;
    ids[3] = -1;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_LOGIN_LIST)) {
        bbios_hle_boot_log("HLE | sceUserServiceGetLoginUserIdList | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceUserServiceGetUserName(
    uint64_t user_id, uint64_t name_ptr, uint64_t buf_size,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)user_id != BBIOS_DEFAULT_USER_ID || name_ptr == 0) {
        return BBIOS_USER_SERVICE_ERROR_INVALID_ARG;
    }
    const char *hunter = "Hunter";
    size_t need = strlen(hunter) + 1U;
    if (buf_size < need) return BBIOS_USER_SERVICE_ERROR_BUFFER_SHORT;
    memcpy((void *)(uintptr_t)name_ptr, hunter, need);
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_NAME)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceUserServiceGetUserName | status=0x00000000 user=%d",
                 (int32_t)user_id);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceUserServiceGetEvent(
    uint64_t event_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (event_ptr == 0) return BBIOS_USER_SERVICE_ERROR_INVALID_ARG;
    if (!atomic_exchange(&g_user_login_pending, false)) {
        return BBIOS_USER_SERVICE_ERROR_NO_EVENT;
    }
    int32_t *ev = (int32_t *)(uintptr_t)event_ptr;
    ev[0] = 0; /* SCE_USER_SERVICE_EVENT_TYPE_LOGIN */
    ev[1] = BBIOS_DEFAULT_USER_ID;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_USER_EVENT)) {
        bbios_hle_boot_log("HLE | sceUserServiceGetEvent | LOGIN user=1");
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceSystemServiceParamGetInt(
    uint64_t param_id, uint64_t out_val_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_val_ptr == 0) return BBIOS_SYSTEM_SERVICE_ERROR_PARAMETER;
    int32_t val = 0;
    switch ((int32_t)param_id) {
        case 1:    val = 1; break; /* Language: English (US) */
        case 2:    val = 1; break; /* Date format: DD/MM/YYYY */
        case 3:    val = 1; break; /* Time format: 24-hour */
        case 4:    val = 0; break; /* Timezone UTC offset minutes */
        case 5:    val = 0; break; /* Summertime */
        case 7:    val = 0; break; /* Game parental level off */
        case 1000: val = 1; break; /* Enter button assign: Cross */
        default:   val = 0; break;
    }
    *(int32_t *)(uintptr_t)out_val_ptr = val;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SYS_PARAM_INT)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceSystemServiceParamGetInt | id=%d val=%d",
                 (int32_t)param_id, val);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_net_new_handle(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)atomic_fetch_add(&g_net_next_handle, 1U);
}

static uint64_t hle_sceNetErrnoLoc(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)&g_net_errno_slot;
}

static uint64_t hle_sceNetCtlGetState(
    uint64_t out_state_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_state_ptr == 0) return 0x80412107ULL;
    *(int32_t *)(uintptr_t)out_state_ptr = 0; /* SCE_NET_CTL_STATE_DISCONNECTED */
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_NET_CTL_STATE)) {
        bbios_hle_boot_log("HLE | sceNetCtlGetState | status=0x00000000 state=0");
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceNetCtlGetInfo(
    uint64_t code, uint64_t out_info_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)code; (void)out_info_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_NET_CTL_ERROR_NOT_CONNECTED;
}

static uint64_t hle_sceNetCtlRegisterCallback(
    uint64_t cb, uint64_t arg, uint64_t out_cid_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)cb; (void)arg; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_cid_ptr == 0) return 0x80412107ULL;
    *(int32_t *)(uintptr_t)out_cid_ptr = (int32_t)atomic_fetch_add(&g_net_next_handle, 1U);
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceNpGetState(
    uint64_t user_id, uint64_t out_state_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_state_ptr == 0) {
        if (subsys_should_log_once(BBIOS_SUBSYS_LOG_NP_STATE)) {
            bbios_hle_boot_log("HLE | sceNpGetState | status=0x80550003");
        }
        return 0x80550003ULL;
    }
    *(int32_t *)(uintptr_t)out_state_ptr = 1; /* SCE_NP_STATE_SIGNED_OUT */
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_NP_STATE)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceNpGetState | status=0x00000000 user=%d state=1",
                 (int32_t)user_id);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceHttpCreateEpoll(
    uint64_t http_ctx, uint64_t out_eh_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)http_ctx; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_eh_ptr == 0) return 0x80431077ULL;
    *(uint64_t *)(uintptr_t)out_eh_ptr = 0x100ULL + (uint64_t)atomic_fetch_add(&g_net_next_handle, 1U);
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceHttpSendFail(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_HTTP_ERROR_NETWORK;
}

/* =========================================================================
 * 3. libSceSaveData (Routes /savedata0 -> Documents/saves/CUSA03173)
 * ========================================================================= */

static void ensure_directory_hierarchy(const char *path) {
    if (!path || path[0] == '\0') return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
#if defined(_WIN32)
            if (i == 2 && tmp[1] == ':') continue;
#endif
            tmp[i] = '\0';
#if defined(_WIN32)
            (void)_mkdir(tmp);
#else
            (void)mkdir(tmp, 0755);
#endif
            tmp[i] = saved;
        }
    }
#if defined(_WIN32)
    (void)_mkdir(tmp);
#else
    (void)mkdir(tmp, 0755);
#endif
}

uint64_t bbios_thunk_sceSaveDataInitialize3(
    uint64_t init_params_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)init_params_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    ensure_directory_hierarchy(bbios_hle_get_savedata_path());
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SAVEDATA_INIT)) {
        bbios_hle_boot_log("HLE | sceSaveDataInitialize3 | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSaveDataMount2(
    uint64_t mount_req_ptr, uint64_t mount_res_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)mount_req_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (mount_res_ptr == 0) {
        if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SAVEDATA_MOUNT2)) {
            char line[128];
            snprintf(line, sizeof(line), "HLE | sceSaveDataMount2 | status=0x%08x",
                     (uint32_t)BBIOS_ORBIS_ERROR_EINVAL);
            bbios_hle_boot_log(line);
        }
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    ensure_directory_hierarchy(bbios_hle_get_savedata_path());

    bbios_savedata_mount_result_t *res = (bbios_savedata_mount_result_t *)(uintptr_t)mount_res_ptr;
    memset(res, 0, sizeof(*res));
    snprintf(res->mount_point, sizeof(res->mount_point), "/savedata0");
    res->required_blocks = 0;
    res->mount_status    = 1U; /* SCE_SAVE_DATA_MOUNT_STATUS_CREATED */
    g_savedata_mounted   = true;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SAVEDATA_MOUNT2)) {
        bbios_hle_boot_log("HLE | sceSaveDataMount2 | status=0x00000000 mount=/savedata0");
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSaveDataUmount(
    uint64_t mount_point_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (mount_point_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    if (!g_savedata_mounted) {
        return BBIOS_ORBIS_OK;
    }
    g_savedata_mounted = false;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSaveDataDirNameSearch(
    uint64_t cond_ptr, uint64_t res_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)cond_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (res_ptr != 0) {
        /* SceSaveDataDirNameSearchResult: zero output counts (hitNum @ +0x00, setNum @ +0x14) only. */
        uint32_t *res = (uint32_t *)(uintptr_t)res_ptr;
        res[0] = 0U;
        res[5] = 0U;
    }
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_SAVEDATA_SEARCH)) {
        bbios_hle_boot_log("HLE | sceSaveDataDirNameSearch | status=0x00000000 hits=0");
    }
    return BBIOS_ORBIS_OK;
}

/* =========================================================================
 * 4. libSceAudioOut (48 kHz PCM Output Ports)
 * ========================================================================= */

uint64_t bbios_thunk_sceAudioOutInit(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceAudioOutOpen(
    uint64_t user_id, uint64_t type, uint64_t index,
    uint64_t grain_len, uint64_t freq, uint64_t param, bbios_x64_context_t *ctx
) {
    (void)user_id; (void)type; (void)index; (void)param; (void)ctx;
    for (int i = 0; i < BBIOS_MAX_AUDIO_PORTS; ++i) {
        if (!g_audio_ports[i].in_use) {
            g_audio_ports[i].in_use                 = true;
            g_audio_ports[i].grain_samples          = (grain_len > 0) ? (uint32_t)grain_len : 256U;
            g_audio_ports[i].sample_rate            = (freq > 0) ? (uint32_t)freq : 48000U;
            g_audio_ports[i].total_frames_submitted = 0;
            if (subsys_should_log_once(BBIOS_SUBSYS_LOG_AUDIOOUT_OPEN)) {
                char line[128];
                snprintf(line, sizeof(line), "HLE | sceAudioOutOpen | handle=%d rate=%u",
                         i + 1, g_audio_ports[i].sample_rate);
                bbios_hle_boot_log(line);
            }
            return (uint64_t)(i + 1);
        }
    }
    return BBIOS_ORBIS_ERROR_EMFILE;
}

uint64_t bbios_thunk_sceAudioOutClose(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= BBIOS_MAX_AUDIO_PORTS || !g_audio_ports[idx].in_use) {
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    g_audio_ports[idx].in_use = false;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceAudioOutOutput(
    uint64_t handle, uint64_t pcm_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    int idx = (int)handle - 1;
    if (idx < 0 || idx >= BBIOS_MAX_AUDIO_PORTS || !g_audio_ports[idx].in_use) {
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    if (pcm_ptr == 0) {
        return 0ULL; /* Orbis drain query: 0 queued samples remaining */
    }
    uint32_t samples = g_audio_ports[idx].grain_samples;
    g_audio_ports[idx].total_frames_submitted += samples;
    return (uint64_t)samples;
}

uint64_t bbios_thunk_sceAudioOutOutputs(
    uint64_t params_ptr, uint64_t count, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (params_ptr == 0 || count == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    typedef struct { int32_t handle; int32_t pad; const void *ptr; } audio_out_param_t;
    const audio_out_param_t *arr = (const audio_out_param_t *)(uintptr_t)params_ptr;
    for (uint32_t i = 0; i < (uint32_t)count; ++i) {
        (void)bbios_thunk_sceAudioOutOutput((uint64_t)arr[i].handle, (uint64_t)(uintptr_t)arr[i].ptr, 0, 0, 0, 0, ctx);
    }
    return BBIOS_ORBIS_OK;
}

/* =========================================================================
 * 5. libSceSysmodule, libSceRtc, libSceVideoOut & libSceGnmDriver
 * ========================================================================= */

static uint64_t hle_sceSysmodule_ok(
    uint64_t mod_id, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)mod_id; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK; /* 0 == SCE_SYSMODULE_LOADED / SCE_OK */
}

static uint64_t hle_sceRtcGetCurrentTick(
    uint64_t out_tick_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_tick_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    struct timespec ts = {0, 0};
    timespec_get(&ts, TIME_UTC);
    /* Orbis tick epoch starts at 0001-01-01T00:00:00Z (+62135596800s before Unix epoch) */
    uint64_t unix_usec = (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
    *(uint64_t *)(uintptr_t)out_tick_ptr = 62135596800000000ULL + unix_usec;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceRtcGetCurrentClockLocalTime(
    uint64_t out_dt_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_dt_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    /* SceRtcDateTime: uint16_t year, month, day, hour, minute, second; uint32_t microsecond */
    uint16_t *dt = (uint16_t *)(uintptr_t)out_dt_ptr;
    dt[0] = 2026U;
    dt[1] = 11U;
    dt[2] = 18U;
    dt[3] = 12U;
    dt[4] = 0U;
    dt[5] = 0U;
    *(uint32_t *)(void *)(dt + 6) = 0U;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceRtcConvertTick(
    uint64_t in_tick_ptr, uint64_t out_tick_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (in_tick_ptr == 0 || out_tick_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint64_t *)(uintptr_t)out_tick_ptr = *(const uint64_t *)(uintptr_t)in_tick_ptr;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceRtcGetTick(
    uint64_t dt_ptr, uint64_t out_tick_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)dt_ptr;
    return hle_sceRtcGetCurrentTick(out_tick_ptr, 0, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_sceRtcSetTick(
    uint64_t out_dt_ptr, uint64_t tick_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)tick_ptr;
    return hle_sceRtcGetCurrentClockLocalTime(out_dt_ptr, 0, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_sceRtcGetDayOfWeek(
    uint64_t year, uint64_t month, uint64_t day,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)year; (void)month; (void)day; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 3ULL; /* Wednesday */
}

uint64_t bbios_thunk_sceVideoOutOpen(
    uint64_t user_id, uint64_t bus_type, uint64_t index,
    uint64_t param_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)user_id; (void)bus_type; (void)index; (void)param_ptr; (void)r8; (void)r9; (void)ctx;
    videoout_lock_acquire();
    if (!g_videoout_open) {
        videoout_reset_port_locked();
        g_videoout_open = true;
    }
    videoout_lock_release();
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_VIDEOOUT_OPEN)) {
        bbios_hle_boot_log("HLE | sceVideoOutOpen | handle=1");
    }
    return 1ULL; /* Primary VideoOut handle */
}

static uint64_t hle_sceVideoOutClose(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    videoout_lock_acquire();
    videoout_reset_port_locked();
    videoout_lock_release();
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutSetFlipRate(
    uint64_t handle, uint64_t rate, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    if ((uint32_t)rate > 2U) return BBIOS_VIDEO_OUT_ERROR_INVALID_VALUE;
    videoout_lock_acquire();
    g_videoout_flip_rate = (uint32_t)rate;
    videoout_lock_release();
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutSetBufferAttribute(
    uint64_t attr_ptr, uint64_t pixel_format, uint64_t tiling_mode,
    uint64_t aspect_ratio, uint64_t width, uint64_t height, bbios_x64_context_t *ctx
) {
    if (!attr_ptr || !ctx || !ctx->rsp) return BBIOS_ORBIS_ERROR_EINVAL;
    uint64_t pitch;
    memcpy(&pitch, (const void *)(uintptr_t)(ctx->rsp + 8), sizeof(pitch));
    const uint32_t attribute[10] = {
        (uint32_t)pixel_format, (uint32_t)tiling_mode, (uint32_t)aspect_ratio,
        (uint32_t)width, (uint32_t)height, (uint32_t)pitch, 0, 0, 0, 0
    };
    memcpy((void *)(uintptr_t)attr_ptr, attribute, sizeof(attribute));
    return (uint32_t)pitch;
}

uint64_t bbios_thunk_sceVideoOutRegisterBuffers(
    uint64_t handle, uint64_t start_index, uint64_t addrs_ptr,
    uint64_t buffer_num, uint64_t attr_ptr, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    int32_t start = (int32_t)start_index;
    int32_t num   = (int32_t)buffer_num;
    if (start < 0 || num <= 0 || start + num > BBIOS_MAX_VIDEOOUT_BUFFERS) {
        return BBIOS_VIDEO_OUT_ERROR_INVALID_VALUE;
    }
    if (addrs_ptr == 0 || attr_ptr == 0) {
        return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    }

    const uint64_t *addrs = (const uint64_t *)(uintptr_t)addrs_ptr;
    const uint32_t *attr  = (const uint32_t *)(uintptr_t)attr_ptr;
    uint32_t width  = attr[3];
    uint32_t height = attr[4];
    uint32_t pitch  = attr[5];
    if (width == 0 || height == 0 || pitch < width) {
        return BBIOS_VIDEO_OUT_ERROR_INVALID_VALUE;
    }

    videoout_lock_acquire();
    int32_t group_idx = -1;
    for (int32_t g = 0; g < BBIOS_MAX_VIDEOOUT_GROUPS; ++g) {
        if (!g_videoout_groups[g].occupied) {
            group_idx = g;
            break;
        }
    }
    if (group_idx < 0) {
        videoout_lock_release();
        return BBIOS_VIDEO_OUT_ERROR_NO_EMPTY_SLOT;
    }
    for (int32_t i = start; i < start + num; ++i) {
        if (g_videoout_slots[i].group_index >= 0) {
            videoout_lock_release();
            return BBIOS_VIDEO_OUT_ERROR_SLOT_OCCUPIED;
        }
    }

    g_videoout_groups[group_idx].occupied       = true;
    g_videoout_groups[group_idx].pixel_format   = attr[0];
    g_videoout_groups[group_idx].tiling_mode    = attr[1];
    g_videoout_groups[group_idx].aspect_ratio   = attr[2];
    g_videoout_groups[group_idx].width          = width;
    g_videoout_groups[group_idx].height         = height;
    g_videoout_groups[group_idx].pitch_in_pixel = pitch;
    g_videoout_groups[group_idx].option         = attr[6];

    for (int32_t i = 0; i < num; ++i) {
        g_videoout_slots[start + i].group_index = group_idx;
        g_videoout_slots[start + i].address     = addrs[i];
        g_videoout_buffer_labels[start + i]     = 0ULL;
    }
    videoout_lock_release();
    return (uint64_t)(uint32_t)group_idx;
}

static uint64_t hle_sceVideoOutUnregisterBuffers(
    uint64_t handle, uint64_t attr_index, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    int32_t g = (int32_t)attr_index;
    videoout_lock_acquire();
    if (g < 0 || g >= BBIOS_MAX_VIDEOOUT_GROUPS || !g_videoout_groups[g].occupied) {
        videoout_lock_release();
        return BBIOS_VIDEO_OUT_ERROR_INVALID_VALUE;
    }
    g_videoout_groups[g].occupied = false;
    for (int i = 0; i < BBIOS_MAX_VIDEOOUT_BUFFERS; ++i) {
        if (g_videoout_slots[i].group_index == g) {
            g_videoout_slots[i].group_index = -1;
            g_videoout_slots[i].address     = 0ULL;
        }
    }
    videoout_lock_release();
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutGetBufferLabelAddress(
    uint64_t handle, uint64_t out_label_addr_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_label_addr_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    *(uint64_t *)(uintptr_t)out_label_addr_ptr = (uint64_t)(uintptr_t)&g_videoout_buffer_labels[0];
    return 16ULL;
}

static uint64_t hle_sceVideoOutAddFlipEvent(
    uint64_t eq_handle, uint64_t handle, uint64_t udata,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    uint64_t rc = bbios_equeue_add_kernel_event(
        eq_handle, BBIOS_VIDEOOUT_EVENT_FLIP, BBIOS_ORBIS_EVFILT_VIDEO_OUT, udata
    );
    return (rc == BBIOS_ORBIS_OK) ? BBIOS_ORBIS_OK : BBIOS_VIDEO_OUT_ERROR_INVALID_EQUEUE;
}

static uint64_t hle_sceVideoOutDeleteFlipEvent(
    uint64_t eq_handle, uint64_t handle, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    uint64_t rc = bbios_equeue_delete_kernel_event(
        eq_handle, BBIOS_VIDEOOUT_EVENT_FLIP, BBIOS_ORBIS_EVFILT_VIDEO_OUT
    );
    return (rc == BBIOS_ORBIS_OK) ? BBIOS_ORBIS_OK : BBIOS_VIDEO_OUT_ERROR_INVALID_EQUEUE;
}

static uint64_t hle_sceVideoOutAddVblankEvent(
    uint64_t eq_handle, uint64_t handle, uint64_t udata,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    uint64_t rc = bbios_equeue_add_kernel_event(
        eq_handle, BBIOS_VIDEOOUT_EVENT_VBLANK, BBIOS_ORBIS_EVFILT_VIDEO_OUT, udata
    );
    return (rc == BBIOS_ORBIS_OK) ? BBIOS_ORBIS_OK : BBIOS_VIDEO_OUT_ERROR_INVALID_EQUEUE;
}

static uint64_t hle_sceVideoOutDeleteVblankEvent(
    uint64_t eq_handle, uint64_t handle, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    uint64_t rc = bbios_equeue_delete_kernel_event(
        eq_handle, BBIOS_VIDEOOUT_EVENT_VBLANK, BBIOS_ORBIS_EVFILT_VIDEO_OUT
    );
    return (rc == BBIOS_ORBIS_OK) ? BBIOS_ORBIS_OK : BBIOS_VIDEO_OUT_ERROR_INVALID_EQUEUE;
}

static uint64_t hle_sceVideoOutGetEventId(
    uint64_t ev_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ev_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    const bbios_orbis_kevent_view_t *ev = (const bbios_orbis_kevent_view_t *)(uintptr_t)ev_ptr;
    if (ev->filter != BBIOS_ORBIS_EVFILT_VIDEO_OUT) return BBIOS_VIDEO_OUT_ERROR_INVALID_EVENT;
    switch (ev->ident) {
        case BBIOS_VIDEOOUT_EVENT_FLIP:   return 0ULL; /* SCE_VIDEO_OUT_EVENT_FLIP */
        case BBIOS_VIDEOOUT_EVENT_VBLANK: return 1ULL; /* SCE_VIDEO_OUT_EVENT_VBLANK */
        default: return BBIOS_VIDEO_OUT_ERROR_INVALID_EVENT;
    }
}

static uint64_t hle_sceVideoOutGetEventData(
    uint64_t ev_ptr, uint64_t out_data_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ev_ptr == 0 || out_data_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    const bbios_orbis_kevent_view_t *ev = (const bbios_orbis_kevent_view_t *)(uintptr_t)ev_ptr;
    if (ev->filter != BBIOS_ORBIS_EVFILT_VIDEO_OUT) return BBIOS_VIDEO_OUT_ERROR_INVALID_EVENT;
    int64_t shifted = ev->data >> 16;
    if (ev->ident == BBIOS_VIDEOOUT_EVENT_FLIP && ev->data < 0) {
        shifted |= (int64_t)0xFFFF000000000000ULL;
    }
    *(int64_t *)(uintptr_t)out_data_ptr = shifted;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutGetEventCount(
    uint64_t ev_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ev_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    const bbios_orbis_kevent_view_t *ev = (const bbios_orbis_kevent_view_t *)(uintptr_t)ev_ptr;
    if (ev->filter != BBIOS_ORBIS_EVFILT_VIDEO_OUT) return BBIOS_VIDEO_OUT_ERROR_INVALID_EVENT;
    return (uint64_t)(((uint64_t)ev->data >> 12) & 0xFULL);
}

bool bbios_hle_get_videoout_buffer(int32_t buffer_index, bbios_videoout_buffer_info_t *out_info) {
    if (buffer_index < 0 || buffer_index >= BBIOS_MAX_VIDEOOUT_BUFFERS || !out_info) {
        return false;
    }
    videoout_lock_acquire();
    int32_t g = g_videoout_slots[buffer_index].group_index;
    if (g < 0 || g >= BBIOS_MAX_VIDEOOUT_GROUPS || !g_videoout_groups[g].occupied) {
        videoout_lock_release();
        return false;
    }
    out_info->address        = g_videoout_slots[buffer_index].address;
    out_info->pixel_format   = g_videoout_groups[g].pixel_format;
    out_info->tiling_mode    = g_videoout_groups[g].tiling_mode;
    out_info->aspect_ratio   = g_videoout_groups[g].aspect_ratio;
    out_info->width          = g_videoout_groups[g].width;
    out_info->height         = g_videoout_groups[g].height;
    out_info->pitch_in_pixel = g_videoout_groups[g].pitch_in_pixel;
    out_info->option         = g_videoout_groups[g].option;
    out_info->group_index    = g;
    videoout_lock_release();
    return true;
}

int bbios_hle_complete_videoout_flip(uint32_t video_handle, int32_t buffer_index, int64_t flip_arg) {
    if (video_handle != 1U) return -1;
    if (buffer_index < -1 || buffer_index >= BBIOS_MAX_VIDEOOUT_BUFFERS) return -1;

    uint64_t now_us = bbios_orbis_monotonic_usec();
    uint64_t tsc    = now_us * 1000ULL;

    videoout_lock_acquire();
    uint32_t flip_rate = g_videoout_flip_rate;
    if (buffer_index >= 0 && g_videoout_slots[buffer_index].group_index < 0) {
        videoout_lock_release();
        return -1;
    }
    g_videoout_flip_status.count        += 1ULL;
    g_videoout_flip_status.process_time  = now_us;
    g_videoout_flip_status.tsc           = tsc;
    if (g_videoout_flip_status.submit_tsc == 0ULL) {
        g_videoout_flip_status.submit_tsc = tsc;
    }
    g_videoout_flip_status.flip_arg       = flip_arg;
    g_videoout_flip_status.current_buffer = buffer_index;
    if (g_videoout_flip_status.flip_pending_num > 0) {
        g_videoout_flip_status.flip_pending_num -= 1;
    }
    if (g_videoout_flip_status.gc_queue_num > 0) {
        g_videoout_flip_status.gc_queue_num -= 1;
    }

    if (g_videoout_prev_buffer >= 0 && g_videoout_prev_buffer < BBIOS_MAX_VIDEOOUT_BUFFERS) {
        g_videoout_buffer_labels[g_videoout_prev_buffer] = 0ULL;
    }
    if (buffer_index >= 0) {
        g_videoout_buffer_labels[buffer_index] = 1ULL;
    }
    g_videoout_prev_buffer = buffer_index;
    videoout_lock_release();

    /* Encode OrbisVideoOutEventData: bits[0..11]=Flip(0x6), bits[12..15]=count(1), bits[16..63]=flip_arg */
    uint64_t raw_ev_data = BBIOS_VIDEOOUT_EVENT_FLIP | (1ULL << 12) | (((uint64_t)flip_arg) << 16);
    bbios_equeue_trigger_kernel_event(
        BBIOS_ORBIS_EVFILT_VIDEO_OUT, BBIOS_VIDEOOUT_EVENT_FLIP, (int64_t)raw_ev_data
    );

    uint64_t period_us = 16667ULL * (uint64_t)(flip_rate + 1U);
    uint64_t vblank_cnt = (now_us / period_us) + 1ULL;
    uint64_t raw_vb_data = BBIOS_VIDEOOUT_EVENT_VBLANK | (1ULL << 12) | (vblank_cnt << 16);
    bbios_equeue_trigger_kernel_event(
        BBIOS_ORBIS_EVFILT_VIDEO_OUT, BBIOS_VIDEOOUT_EVENT_VBLANK, (int64_t)raw_vb_data
    );
    return 0;
}

uint64_t bbios_thunk_sceVideoOutSubmitFlip(
    uint64_t handle, uint64_t buf_index, uint64_t flip_mode,
    uint64_t flip_arg, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)flip_mode; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    int32_t idx = (int32_t)buf_index;
    if (idx < -1 || idx >= BBIOS_MAX_VIDEOOUT_BUFFERS) return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
    if (idx >= 0) {
        bbios_videoout_buffer_info_t info;
        if (!bbios_hle_get_videoout_buffer(idx, &info)) {
            return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
        }
    }
    if (bbios_hle_complete_videoout_flip((uint32_t)handle, idx, (int64_t)flip_arg) != 0) {
        return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutIsFlipPending(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    videoout_lock_acquire();
    int32_t pending = g_videoout_flip_status.flip_pending_num;
    videoout_lock_release();
    return (uint64_t)(uint32_t)pending;
}

static uint64_t hle_sceVideoOutGetVblankStatus(
    uint64_t handle, uint64_t status_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    uint64_t now_us = bbios_orbis_monotonic_usec();
    bbios_orbis_vblank_status_t vb;
    memset(&vb, 0, sizeof(vb));
    vb.count        = (now_us / 16667ULL) + 1ULL;
    vb.process_time = now_us;
    vb.tsc          = now_us * 1000ULL;
    memcpy((void *)(uintptr_t)status_ptr, &vb, sizeof(vb));
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutWaitVblank(
    uint64_t handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutGetResolutionStatus(
    uint64_t handle, uint64_t status_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)handle; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    uint32_t *st = (uint32_t *)(uintptr_t)status_ptr;
    memset(st, 0, 64U);
    st[0] = 1920U; /* fullWidth */
    st[1] = 1080U; /* fullHeight */
    st[2] = 1920U; /* paneWidth */
    st[3] = 1080U; /* paneHeight */
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOutGetFlipStatus(
    uint64_t handle, uint64_t status_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) return BBIOS_VIDEO_OUT_ERROR_INVALID_ADDRESS;
    if ((int32_t)handle != 1) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
    videoout_lock_acquire();
    memcpy((void *)(uintptr_t)status_ptr, &g_videoout_flip_status, sizeof(g_videoout_flip_status));
    videoout_lock_release();
    return BBIOS_ORBIS_OK;
}

bool bbios_hle_get_compute_queue(uint32_t queue_id, bbios_gnm_compute_queue_t *out_queue) {
    if (!queue_id || queue_id > sizeof(g_compute_queues) / sizeof(g_compute_queues[0]) ||
        !out_queue) return false;
    while (atomic_flag_test_and_set_explicit(&g_compute_queue_lock, memory_order_acquire)) {}
    const bool mapped = g_compute_queues[queue_id - 1U].ring_address != 0;
    if (mapped) *out_queue = g_compute_queues[queue_id - 1U];
    atomic_flag_clear_explicit(&g_compute_queue_lock, memory_order_release);
    return mapped;
}

void bbios_hle_set_compute_queue_notifier(bbios_gnm_compute_notify_fn notify) {
    atomic_store(&g_compute_notify, notify);
}

static uint64_t hle_sceGnmDingDong(
    uint64_t queue, uint64_t next, uint64_t rdx, uint64_t rcx,
    uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
    if (bbios_bbgpu_ios_is_active()) {
        (void)bbios_bbgpu_ios_ding_dong((uint32_t)queue, (uint32_t)next);
        return BBIOS_ORBIS_OK;
    }
#endif
    const bbios_gnm_compute_notify_fn notify = atomic_load(&g_compute_notify);
    bbios_gnm_compute_queue_t mapped;
    if (notify && bbios_hle_get_compute_queue((uint32_t)queue, &mapped) &&
        (uint32_t)next < mapped.ring_words) {
        notify((uint32_t)queue, (uint32_t)next);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceGnmMapComputeQueue(
    uint64_t pipe, uint64_t queue, uint64_t ring_address,
    uint64_t size, uint64_t read_address, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r9; (void)ctx;
    const uint32_t ring_words = (uint32_t)size;
    if ((uint32_t)pipe >= 8) return 0x80d17000ULL;
    if ((uint32_t)queue >= 8) return 0x80d17001ULL;
    if (!ring_words || (ring_words & (ring_words - 1))) return 0x80d17002ULL;
    if (!ring_address || (ring_address & 255U)) return 0x80d17003ULL;
    if (!read_address || (read_address & 3U)) return 0x80d17004ULL;

    while (atomic_flag_test_and_set_explicit(&g_compute_queue_lock, memory_order_acquire)) {}
    uint64_t result = BBIOS_ORBIS_ERROR_EBUSY;
    for (size_t index = 0; index < sizeof(g_compute_queues) / sizeof(g_compute_queues[0]); ++index) {
        if (g_compute_queues[index].ring_address) continue;
        *(uint32_t *)(uintptr_t)read_address = 0;
        g_compute_queues[index] =
            (bbios_gnm_compute_queue_t){ring_address, read_address, ring_words};
        result = index + 1;
        break;
    }
    atomic_flag_clear_explicit(&g_compute_queue_lock, memory_order_release);
    return result;
}

static uint64_t hle_sceGnmUnmapComputeQueue(
    uint64_t queue, uint64_t rsi, uint64_t rdx, uint64_t rcx,
    uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    const uint32_t id = (uint32_t)queue;
    if (!id || id > sizeof(g_compute_queues) / sizeof(g_compute_queues[0])) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    while (atomic_flag_test_and_set_explicit(&g_compute_queue_lock, memory_order_acquire)) {}
    g_compute_queues[id - 1U] = (bbios_gnm_compute_queue_t){0};
    atomic_flag_clear_explicit(&g_compute_queue_lock, memory_order_release);
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceGnmSetCsShader(
    uint64_t command_buffer, uint64_t capacity, uint64_t registers,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    uint32_t *output = (uint32_t *)(uintptr_t)command_buffer;
    const uint32_t *shader = (const uint32_t *)(uintptr_t)registers;
    enum { packet_words = 25 };
    if (!output || (uint32_t)capacity < packet_words || !shader ||
        ((command_buffer | registers) & 3U) || shader[1] != 0) {
        return (uint32_t)-1;
    }
    const uint32_t packets[packet_words] = {
        0xc0027600U, 0x20cU, shader[0], shader[1],           /* COMPUTE_PGM_LO/HI */
        0xc0027600U, 0x212U, shader[2], shader[3],           /* COMPUTE_PGM_RSRC1/2 */
        0xc0037600U, 0x207U, shader[4], shader[5], shader[6], /* COMPUTE_NUM_THREAD_X/Y/Z */
        0xc00a1000U,                                      /* Type 3 NOP with eleven payload DWORDs */
    };
    memcpy(output, packets, sizeof(packets));
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceGnmSetPsShader(
    uint64_t command_buffer, uint64_t capacity, uint64_t registers,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    enum { packet_words = 40 };
    uint32_t *output = (uint32_t *)(uintptr_t)command_buffer;
    const uint32_t *shader = (const uint32_t *)(uintptr_t)registers;
    if (!output || (uint32_t)capacity < packet_words || ((command_buffer | registers) & 3U) ||
        (shader && shader[1] != 0)) return (uint32_t)-1;

    if (!shader) {
        const uint32_t disabled[packet_words] = {
            0xc0027600U, 0x008U, 0, 0,    /* SPI_SHADER_PGM_LO/HI_PS */
            0xc0016900U, 0x203U, 0,       /* DB_SHADER_CONTROL */
            0xc01f1000U,
        };
        memcpy(output, disabled, sizeof(disabled));
        return BBIOS_ORBIS_OK;
    }

    const uint32_t packets[packet_words] = {
        0xc0027600U, 0x008U, shader[0], 0,
        0xc0027600U, 0x00aU, shader[2], shader[3],
        0xc0026900U, 0x1c4U, shader[4], shader[5],
        0xc0026900U, 0x1b3U, shader[6], shader[7],
        0xc0016900U, 0x1b6U, shader[8],
        0xc0016900U, 0x1b8U, shader[9],
        0xc0016900U, 0x203U, shader[10],
        0xc0016900U, 0x08fU, shader[11],
        0xc00a1000U,
    };
    memcpy(output, packets, sizeof(packets));
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceGnmSetVsShader(
    uint64_t command_buffer, uint64_t capacity, uint64_t registers,
    uint64_t modifier, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    enum { packet_words = 29 };
    const uint32_t modifier_mask = 0x030003c0U;
    uint32_t *output = (uint32_t *)(uintptr_t)command_buffer;
    const uint32_t *shader = (const uint32_t *)(uintptr_t)registers;
    if (!output || !shader || (uint32_t)capacity < packet_words || ((command_buffer | registers) & 3U) ||
        ((uint32_t)modifier & ~modifier_mask) || shader[1] != 0) return (uint32_t)-1;

    const uint32_t rsrc1 = (uint32_t)modifier ? (shader[2] & ~modifier_mask) | (uint32_t)modifier : shader[2];
    const uint32_t packets[packet_words] = {
        0xc0027600U, 0x048U, shader[0], 0,             /* SPI_SHADER_PGM_LO/HI_VS */
        0xc0027600U, 0x04aU, rsrc1, shader[3],         /* SPI_SHADER_PGM_RSRC1/2_VS */
        0xc0016900U, 0x207U, shader[6],                /* PA_CL_VS_OUT_CNTL */
        0xc0016900U, 0x1b1U, shader[4],                /* SPI_VS_OUT_CONFIG */
        0xc0016900U, 0x1c3U, shader[5],                /* SPI_SHADER_POS_FORMAT */
        0xc00a1000U,
    };
    memcpy(output, packets, sizeof(packets));
    return BBIOS_ORBIS_OK;
}

void bbios_hle_set_graphics_submit_handler(bbios_gnm_gfx_submit_fn handler) {
    atomic_store(&g_gfx_submit_handler, handler);
}

static void retire_completed_dcb_fences(const uint32_t *words, size_t count, unsigned depth, bool *out_eop_irq) {
    if (!words || depth > 4U) return;
    for (size_t offset = 0; offset < count;) {
        uint32_t header = words[offset];
        if ((header >> 30) == 2U) {
            offset += 1U;
            continue;
        }
        if ((header >> 30) != 3U) break;
        size_t length = ((header >> 16) & 0x3FFFU) + 2U;
        if (length > count - offset) break;
        uint32_t opcode = (header >> 8) & 0xFFU;

        if (opcode == 0x10U && length == 64U) {
            /* Orbis prepareFlip / prepareFlipLabel / prepareFlipInterrupt[Label] marker at end of DCB */
            uint32_t payload_type = words[offset + 1U];
            if (payload_type == 0x68750778U || payload_type == 0x68750781U) {
                uint64_t dst = ((uint64_t)(words[offset + 3U] & 0xFFFFU) << 32) | (words[offset + 2U] & ~3U);
                uint32_t val = words[offset + 4U];
                if (dst != 0ULL) {
                    (void)bbios_hle_gpu_signal(dst, val, sizeof(uint32_t));
                }
            }
            if ((payload_type == 0x68750780U || payload_type == 0x68750781U) && out_eop_irq) {
                *out_eop_irq = true;
            }
        } else if (opcode == 0x37U && length >= 5U) {
            /* WRITE_DATA to memory */
            uint32_t dst_sel = (words[offset + 1U] >> 8) & 0xFU;
            if (dst_sel == 2U || dst_sel == 5U) {
                uint64_t dst = ((uint64_t)(words[offset + 3U] & 0xFFFFU) << 32) | (words[offset + 2U] & ~3U);
                size_t data_words = length - 4U;
                if (dst != 0ULL && data_words == 1U) {
                    (void)bbios_hle_gpu_signal(dst, words[offset + 4U], sizeof(uint32_t));
                } else if (dst != 0ULL && data_words == 2U) {
                    uint64_t v64 = ((uint64_t)words[offset + 5U] << 32) | words[offset + 4U];
                    (void)bbios_hle_gpu_signal(dst, v64, sizeof(uint64_t));
                } else if (dst != 0ULL && data_words > 0U) {
                    (void)bbios_hle_gpu_write(dst, &words[offset + 4U], data_words * sizeof(uint32_t));
                }
            }
        } else if (opcode == 0x47U && length == 6U) {
            /* EVENT_WRITE_EOP */
            uint32_t data_cntl = words[offset + 3U];
            uint32_t data_sel  = (data_cntl >> 29) & 0x7U;
            uint32_t int_sel   = (data_cntl >> 24) & 0x3U;
            uint64_t dst       = ((uint64_t)(data_cntl & 0xFFFFU) << 32) | (words[offset + 2U] & ~3U);
            if (dst != 0ULL) {
                if (data_sel == 1U) {
                    (void)bbios_hle_gpu_signal(dst, words[offset + 4U], sizeof(uint32_t));
                } else if (data_sel == 2U) {
                    uint64_t v64 = ((uint64_t)words[offset + 5U] << 32) | words[offset + 4U];
                    (void)bbios_hle_gpu_signal(dst, v64, sizeof(uint64_t));
                } else if (data_sel == 3U) {
                    uint64_t tsc = bbios_orbis_monotonic_usec() * 1000ULL;
                    (void)bbios_hle_gpu_signal(dst, tsc, sizeof(uint64_t));
                }
            }
            if (int_sel != 0U && out_eop_irq) {
                *out_eop_irq = true;
            }
        } else if (opcode == 0x49U && length == 7U) {
            /* RELEASE_MEM */
            uint32_t data_sel = words[offset + 2U] >> 29;
            uint32_t int_sel  = (words[offset + 2U] >> 24) & 0x7U;
            uint64_t dst      = ((uint64_t)(words[offset + 4U] & 0xFFFFU) << 32) | (words[offset + 3U] & ~3U);
            if (dst != 0ULL && data_sel == 1U) {
                (void)bbios_hle_gpu_signal(dst, words[offset + 5U], sizeof(uint32_t));
            } else if (dst != 0ULL && data_sel == 2U) {
                uint64_t v64 = ((uint64_t)words[offset + 6U] << 32) | words[offset + 5U];
                (void)bbios_hle_gpu_signal(dst, v64, sizeof(uint64_t));
            }
            if (int_sel != 0U && out_eop_irq) {
                *out_eop_irq = true;
            }
        } else if (opcode == 0x3FU && length == 4U) {
            /* INDIRECT_BUFFER */
            uint64_t ib_addr  = ((uint64_t)(words[offset + 2U] & 0xFFFFU) << 32) | (words[offset + 1U] & ~3U);
            uint32_t ib_words = words[offset + 3U] & 0xFFFFFU;
            if (ib_addr != 0ULL && ib_words > 0U && ib_words <= 262144U) {
                retire_completed_dcb_fences((const uint32_t *)(uintptr_t)ib_addr, ib_words, depth + 1U, out_eop_irq);
            }
        }

        offset += length;
    }
}

void bbios_hle_retire_dcb_fences(uint32_t count, const void *const *dcb_ptrs, const uint32_t *dcb_sizes_bytes) {
    if (!dcb_ptrs || !dcb_sizes_bytes) return;
    bool need_eop_irq = false;
    for (uint32_t i = 0U; i < count; ++i) {
        if (dcb_ptrs[i] && dcb_sizes_bytes[i] >= sizeof(uint32_t)) {
            retire_completed_dcb_fences(
                (const uint32_t *)dcb_ptrs[i], dcb_sizes_bytes[i] / sizeof(uint32_t), 0U, &need_eop_irq
            );
        }
    }
    if (need_eop_irq) {
        bbios_equeue_trigger_kernel_event(
            BBIOS_ORBIS_EVFILT_GRAPHICS_CORE, BBIOS_GNM_EVENT_GFX_EOP, (int64_t)BBIOS_GNM_EVENT_GFX_EOP
        );
    }
}

static uint64_t submit_gnm_common(
    uint64_t count,
    uint64_t dcb_addrs,
    uint64_t dcb_sizes,
    uint64_t ccb_addrs,
    uint64_t ccb_sizes,
    const bbios_gnm_flip_request_t *flip_req
) {
    if ((uint32_t)count == 0U) {
        if (flip_req && flip_req->has_flip) {
            if (bbios_hle_complete_videoout_flip(flip_req->video_handle, flip_req->buffer_index, flip_req->flip_arg) != 0) {
                return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
            }
        }
        return BBIOS_ORBIS_OK;
    }
    if (!dcb_addrs || !dcb_sizes || (!ccb_addrs != !ccb_sizes)) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    const void *const *dcbs = (const void *const *)(uintptr_t)dcb_addrs;
    const uint32_t    *dszs = (const uint32_t *)(uintptr_t)dcb_sizes;
    const void *const *ccbs = (const void *const *)(uintptr_t)ccb_addrs;
    const uint32_t    *cszs = (const uint32_t *)(uintptr_t)ccb_sizes;

    if (flip_req && flip_req->has_flip) {
        if (flip_req->video_handle != 1U) return BBIOS_VIDEO_OUT_ERROR_INVALID_HANDLE;
        if (flip_req->buffer_index < 0 || flip_req->buffer_index >= BBIOS_MAX_VIDEOOUT_BUFFERS) {
            return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
        }
        bbios_videoout_buffer_info_t info;
        if (!bbios_hle_get_videoout_buffer(flip_req->buffer_index, &info)) {
            return BBIOS_VIDEO_OUT_ERROR_INVALID_INDEX;
        }
        videoout_lock_acquire();
        g_videoout_flip_status.gc_queue_num     += 1;
        g_videoout_flip_status.flip_pending_num += 1;
        g_videoout_flip_status.submit_tsc        = bbios_orbis_monotonic_usec() * 1000ULL;
        videoout_lock_release();
    }

    int exec_rc = 0;
    bbios_gnm_gfx_submit_fn handler = atomic_load(&g_gfx_submit_handler);
    if (handler) {
        exec_rc = handler((uint32_t)count, dcbs, dszs, ccbs, cszs, flip_req);
    }
#if defined(BBIOS_HAS_METAL_BACKEND)
    if (!handler) {
        exec_rc = bbios_gpu_submit_gnm_command_buffers((uint32_t)count, dcbs, dszs, ccbs, cszs);
    }
#else
    if (!handler) {
        exec_rc = 1;
    }
#endif
    if (exec_rc < 0) {
        if (flip_req && flip_req->has_flip) {
            videoout_lock_acquire();
            if (g_videoout_flip_status.gc_queue_num > 0) g_videoout_flip_status.gc_queue_num -= 1;
            if (g_videoout_flip_status.flip_pending_num > 0) g_videoout_flip_status.flip_pending_num -= 1;
            videoout_lock_release();
        }
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    if (exec_rc > 0) {
        bbios_hle_retire_dcb_fences((uint32_t)count, dcbs, dszs);
        if (flip_req && flip_req->has_flip) {
            (void)bbios_hle_complete_videoout_flip(
                flip_req->video_handle, flip_req->buffer_index, flip_req->flip_arg
            );
        }
    } else if (flip_req && flip_req->has_flip) {
        videoout_lock_acquire();
        g_videoout_buffer_labels[flip_req->buffer_index] = 1ULL;
        videoout_lock_release();
    }

    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceGnmSubmitCommandBuffers(
    uint64_t count, uint64_t dcb_addrs, uint64_t dcb_sizes,
    uint64_t ccb_addrs, uint64_t ccb_sizes, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r9; (void)ctx;
    bbios_gnm_flip_request_t no_flip = {false, 0U, -1, 0U, 0};
    return submit_gnm_common(count, dcb_addrs, dcb_sizes, ccb_addrs, ccb_sizes, &no_flip);
}

uint64_t bbios_thunk_sceGnmSubmitAndFlipCommandBuffers(
    uint64_t count, uint64_t dcb_addrs, uint64_t dcb_sizes,
    uint64_t ccb_addrs, uint64_t ccb_sizes, uint64_t video_handle, bbios_x64_context_t *ctx
) {
    bbios_gnm_flip_request_t flip = {false, (uint32_t)video_handle, -1, 1U, 0};
    if (ctx && ctx->rsp != 0ULL) {
        uint64_t stack_args[3] = {0ULL, 1ULL, 0ULL};
        memcpy(stack_args, (const void *)(uintptr_t)(ctx->rsp + 8ULL), sizeof(stack_args));
        flip.has_flip     = true;
        flip.buffer_index = (int32_t)(uint32_t)stack_args[0];
        flip.flip_mode    = (uint32_t)stack_args[1];
        flip.flip_arg     = (int64_t)stack_args[2];
    }
    return submit_gnm_common(count, dcb_addrs, dcb_sizes, ccb_addrs, ccb_sizes, &flip);
}

static uint64_t hle_sceGnmSubmitDone(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceGnmAddEqEvent(
    uint64_t eq_handle, uint64_t event_id, uint64_t udata,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_equeue_add_kernel_event(eq_handle, event_id, BBIOS_ORBIS_EVFILT_GRAPHICS_CORE, udata);
}

static uint64_t hle_sceGnmDeleteEqEvent(
    uint64_t eq_handle, uint64_t event_id, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_equeue_delete_kernel_event(eq_handle, event_id, BBIOS_ORBIS_EVFILT_GRAPHICS_CORE);
}

static uint64_t hle_sceGnmGetEqEventType(
    uint64_t ev_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ev_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    const bbios_orbis_kevent_view_t *ev = (const bbios_orbis_kevent_view_t *)(uintptr_t)ev_ptr;
    if (ev->filter != BBIOS_ORBIS_EVFILT_GRAPHICS_CORE) return BBIOS_ORBIS_ERROR_EINVAL;
    return ev->ident;
}

static uint64_t hle_sceGnmInsertWaitFlipDone(
    uint64_t cmdbuf_ptr, uint64_t size_dw, uint64_t vo_handle,
    uint64_t buf_idx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    if (cmdbuf_ptr == 0 || (uint32_t)size_dw != 7U || (int32_t)vo_handle != 1 ||
        (uint32_t)buf_idx >= BBIOS_MAX_VIDEOOUT_BUFFERS) {
        return (uint64_t)(uint32_t)-1;
    }
    uint64_t label_addr = (uint64_t)(uintptr_t)&g_videoout_buffer_labels[(uint32_t)buf_idx];
    uint32_t *pkt = (uint32_t *)(uintptr_t)cmdbuf_ptr;
    pkt[0] = 0xC0053C00U; /* WAIT_REG_MEM (5 body DWORDs) */
    pkt[1] = 0x00000013U; /* Memory, Equal (== 0) */
    pkt[2] = (uint32_t)(label_addr & ~3ULL);
    pkt[3] = (uint32_t)(label_addr >> 32);
    pkt[4] = 0U;          /* reference = 0 (unlocked) */
    pkt[5] = 0xFFFFFFFFU; /* mask */
    pkt[6] = 10U;         /* poll interval */
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceGnmAreSubmitsAllowed(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 1ULL; /* Submits allowed */
}

static uint64_t hle_sceGnmValidateCommandBuffers(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    /* The validation interface is disabled on retail firmware. */
    return 0x80D13FFFULL;
}

static uint64_t hle_sceAppContentInitialize(
    uint64_t init_param_ptr, uint64_t boot_param_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)init_param_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (boot_param_ptr != 0ULL) {
        memset((void *)(uintptr_t)boot_param_ptr, 0, 32U);
    }
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_APP_CONTENT_INIT)) {
        bbios_hle_boot_log("HLE | sceAppContentInitialize | status=0x00000000");
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceAppContentAppParamGetInt(
    uint64_t param_id, uint64_t out_value_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    int32_t val = (param_id == 0ULL) ? 3 : 0;
    if (out_value_ptr != 0ULL) {
        /* param_id 0 = SKU_FLAG -> 3 (SCE_APP_CONTENT_APPPARAM_SKU_FLAG_FULL, GOTY + Old Hunters) */
        *(int32_t *)(uintptr_t)out_value_ptr = val;
    }
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_APP_CONTENT_PARAM)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceAppContentAppParamGetInt | id=%u val=%d",
                 (uint32_t)param_id, val);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint32_t g_playgo_chunks = 1U;

static uint64_t hle_scePlayGoInitialize(
    uint64_t params_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)params_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    g_playgo_chunks = 1U;
    char chunk_path[1024];
    if (bbios_hle_translate_orbis_path("/app0/sce_sys/playgo-chunk.dat", chunk_path, sizeof(chunk_path)) == 0) {
        FILE *fp = fopen(chunk_path, "rb");
        if (fp) {
            uint8_t hdr[12];
            if (fread(hdr, 1U, sizeof(hdr), fp) == sizeof(hdr)) {
                uint32_t n = (uint32_t)hdr[10] | ((uint32_t)hdr[11] << 8);
                if (n > 0U && n <= 1024U) g_playgo_chunks = n;
            }
            fclose(fp);
        }
    }
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_PLAYGO_INIT)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | scePlayGoInitialize | chunks=%u", g_playgo_chunks);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePlayGoOpen(
    uint64_t out_handle_ptr, uint64_t param_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)param_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_handle_ptr == 0ULL) return 0x80B2000AULL;
    *(int32_t *)(uintptr_t)out_handle_ptr = 1;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_PLAYGO_OPEN)) {
        bbios_hle_boot_log("HLE | scePlayGoOpen | status=0x00000000 handle=1");
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePlayGoGetChunkId(
    uint64_t handle, uint64_t ids_ptr, uint64_t count,
    uint64_t out_count_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return 0x80B20009ULL;
    if (out_count_ptr == 0ULL) return 0x80B2000AULL;
    uint32_t total = g_playgo_chunks ? g_playgo_chunks : 1U;
    if (ids_ptr == 0ULL) {
        *(uint32_t *)(uintptr_t)out_count_ptr = total;
        return BBIOS_ORBIS_OK;
    }
    if ((uint32_t)count == 0U) return 0x80B2000BULL;
    uint32_t n = ((uint32_t)count < total) ? (uint32_t)count : total;
    uint16_t *ids = (uint16_t *)(uintptr_t)ids_ptr;
    for (uint32_t i = 0U; i < n; ++i) ids[i] = (uint16_t)i;
    *(uint32_t *)(uintptr_t)out_count_ptr = n;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePlayGoGetLocus(
    uint64_t handle, uint64_t ids_ptr, uint64_t count,
    uint64_t loci_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    if ((int32_t)handle != 1) return 0x80B20009ULL;
    if (ids_ptr == 0ULL || loci_ptr == 0ULL) return 0x80B2000AULL;
    if ((uint32_t)count == 0U) return 0x80B2000BULL;
    int8_t *loci = (int8_t *)(uintptr_t)loci_ptr;
    for (uint32_t i = 0U; i < (uint32_t)count; ++i) {
        loci[i] = 3; /* SCE_PLAYGO_LOCUS_LOCAL_FAST */
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceDiscMapIsRequestOnHDD(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0x81100004ULL; /* SCE_DISC_MAP_ERROR_NO_BITMAP_INFO */
}

static uint64_t hle_sceDialogStatusFinished(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 3ULL; /* SCE_COMMON_DIALOG_STATUS_FINISHED */
}

static uint64_t hle_sceDialogGetResult(
    uint64_t result_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (result_ptr == 0ULL) return BBIOS_ORBIS_ERROR_EINVAL;
    int32_t *res = (int32_t *)(uintptr_t)result_ptr;
    res[0] = 0; /* mode */
    res[1] = 0; /* result = SCE_OK */
    res[2] = 1; /* buttonId = OK */
    return BBIOS_ORBIS_OK;
}

static uint64_t trophy_out_handle_common(uint64_t out_ptr, unsigned slot, const char *fn_name) {
    if (out_ptr == 0ULL) {
        if (subsys_should_log_once(slot)) {
            char line[128];
            snprintf(line, sizeof(line), "HLE | %s | status=0x80551604", fn_name);
            bbios_hle_boot_log(line);
        }
        return 0x80551604ULL;
    }
    int32_t handle = (int32_t)atomic_fetch_add(&g_net_next_handle, 1U);
    *(int32_t *)(uintptr_t)out_ptr = handle;
    if (subsys_should_log_once(slot)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | %s | status=0x00000000 handle=%d", fn_name, handle);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceNpTrophyCreateContext(
    uint64_t out_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return trophy_out_handle_common(out_ptr, BBIOS_SUBSYS_LOG_TROPHY_CONTEXT, "sceNpTrophyCreateContext");
}

static uint64_t hle_sceNpTrophyCreateHandle(
    uint64_t out_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return trophy_out_handle_common(out_ptr, BBIOS_SUBSYS_LOG_TROPHY_HANDLE, "sceNpTrophyCreateHandle");
}

static uint64_t hle_sceNpTrophyRegisterContext(
    uint64_t context, uint64_t handle, uint64_t options,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)options; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (subsys_should_log_once(BBIOS_SUBSYS_LOG_TROPHY_REGISTER)) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceNpTrophyRegisterContext | ctx=%d handle=%d status=0x00000000",
                 (int32_t)context, (int32_t)handle);
        bbios_hle_boot_log(line);
    }
    return BBIOS_ORBIS_OK;
}

void bbios_register_subsystem_nids(void) {
    /* libScePad */
    bbios_hle_register_nid("libScePad", "hv1luiJrqQM", "scePadInit", bbios_thunk_scePadInit);
    bbios_hle_register_nid("libScePad", "xk0AcarP3V4", "scePadOpen", bbios_thunk_scePadOpen);
    bbios_hle_register_nid("libScePad", "6ncge5+l5Qs", "scePadClose", bbios_thunk_scePadClose);
    bbios_hle_register_nid("libScePad", "YndgXqQVV7c", "scePadReadState", bbios_thunk_scePadReadState);
    bbios_hle_register_nid("libScePad", "q1cHNfGycLI", "scePadRead", bbios_thunk_scePadRead);
    bbios_hle_register_nid("libScePad", "gjP9-KQzoUk", "scePadGetControllerInformation", bbios_thunk_scePadGetControllerInformation);
    bbios_hle_register_nid("libScePad", "RR4novUEENY", "scePadSetLightBar", bbios_thunk_scePadSetLightBar);
    bbios_hle_register_nid("libScePad", "DscD1i9HX1w", "scePadResetLightBar", bbios_thunk_scePadResetLightBar);
    bbios_hle_register_nid("libScePad", "yFVnOdGxvZY", "scePadSetVibration", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libScePad", "rIZnR6eSpvk", "scePadResetOrientation", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libScePad", "r44mAxdSG+U", "scePadSetAngularVelocityDeadbandState", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libScePad", "vDLMoJLde8I", "scePadSetTiltCorrectionState", hle_sceSysmodule_ok);

    /* libSceSystemService */
    bbios_hle_register_nid("libSceSystemService", "Vo5V8KAwCmk", "sceSystemServiceHideSplashScreen", bbios_thunk_sceSystemServiceHideSplashScreen);
    bbios_hle_register_nid("libSceSystemService", "rPo6tV8D9bM", "sceSystemServiceGetStatus", bbios_thunk_sceSystemServiceGetStatus);
    bbios_hle_register_nid("libSceSystemService", "656LMQSrg6U", "sceSystemServiceReceiveEvent", bbios_thunk_sceSystemServiceReceiveEvent);
    bbios_hle_register_nid("libSceSystemService", "fZo48un7LK4", "sceSystemServiceParamGetInt", hle_sceSystemServiceParamGetInt);

    /* libSceUserService */
    bbios_hle_register_nid("libSceUserService", "j3YMu1MVNNo", "sceUserServiceInitialize", bbios_thunk_sceUserServiceInitialize);
    bbios_hle_register_nid("libSceUserService", "CdWp0oHWGr0", "sceUserServiceGetInitialUser", bbios_thunk_sceUserServiceGetInitialUser);
    bbios_hle_register_nid("libSceUserService", "fPhymKNvK-A", "sceUserServiceGetLoginUserIdList", bbios_thunk_sceUserServiceGetLoginUserIdList);
    bbios_hle_register_nid("libSceUserService", "1xxcMiGu2fo", "sceUserServiceGetUserName", hle_sceUserServiceGetUserName);
    bbios_hle_register_nid("libSceUserService", "yH17Q6NWtVg", "sceUserServiceGetEvent", hle_sceUserServiceGetEvent);

    /* Offline Network / PSN / HTTP contracts */
    bbios_hle_register_nid("libSceNet", "Nlev7Lg8k3A", "sceNetInit", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNet", "cTGkc6-TBlI", "sceNetTerm", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNet", "dgJBaeJnGpo", "sceNetPoolCreate", hle_net_new_handle);
    bbios_hle_register_nid("libSceNet", "K7RlrTkI-mw", "sceNetPoolDestroy", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNet", "HQOwnfMGipQ", "sceNetErrnoLoc", hle_sceNetErrnoLoc);
    bbios_hle_register_nid("libSceNetCtl", "uBPlr0lbuiI", "sceNetCtlGetState", hle_sceNetCtlGetState);
    bbios_hle_register_nid("libSceNetCtl", "obuxdTiwkF8", "sceNetCtlGetInfo", hle_sceNetCtlGetInfo);
    bbios_hle_register_nid("libSceNetCtl", "UJ+Z7Q+4ck0", "sceNetCtlRegisterCallback", hle_sceNetCtlRegisterCallback);
    bbios_hle_register_nid("libSceNetCtl", "iQw3iQPhvUQ", "sceNetCtlCheckCallback", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNetCtl", "Rqm2OnZMCz0", "sceNetCtlUnregisterCallback", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNpManager", "eQH7nWPcAgc", "sceNpGetState", hle_sceNpGetState);
    bbios_hle_register_nid("libSceNpManager", "A2CQ3kgSopQ", "sceNpSetContentRestriction", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNpManager", "3Zl8BePTh9Y", "sceNpCheckCallback", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSsl", "hdpVEUDFW3s", "sceSslInit", hle_net_new_handle);
    bbios_hle_register_nid("libSceSsl", "0K1yQ6Lv-Yc", "sceSslTerm", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceHttp", "A9cVMUtEp4Y", "sceHttpInit", hle_net_new_handle);
    bbios_hle_register_nid("libSceHttp", "Ik-KpLTlf7Q", "sceHttpTerm", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceHttp", "0gYjPTR-6cY", "sceHttpCreateTemplate", hle_net_new_handle);
    bbios_hle_register_nid("libSceHttp", "4I8vEpuEhZ8", "sceHttpDeleteTemplate", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceHttp", "6381dWF+xsQ", "sceHttpCreateEpoll", hle_sceHttpCreateEpoll);
    bbios_hle_register_nid("libSceHttp", "wYhXVfS2Et4", "sceHttpDestroyEpoll", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceHttp", "1e2BNwI-XzE", "sceHttpSendRequest", hle_sceHttpSendFail);

    /* libSceSaveData */
    bbios_hle_register_nid("libSceSaveData", "TywrFKCoLGY", "sceSaveDataInitialize3", bbios_thunk_sceSaveDataInitialize3);
    bbios_hle_register_nid("libSceSaveData", "0z45PIH+SNI", "sceSaveDataMount2", bbios_thunk_sceSaveDataMount2);
    bbios_hle_register_nid("libSceSaveData", "BMR4F-Uek3E", "sceSaveDataUmount", bbios_thunk_sceSaveDataUmount);
    bbios_hle_register_nid("libSceSaveData", "dyIhnXq-0SM", "sceSaveDataDirNameSearch", bbios_thunk_sceSaveDataDirNameSearch);

    /* libSceAudioOut */
    bbios_hle_register_nid("libSceAudioOut", "JfEPXVxhFqA", "sceAudioOutInit", bbios_thunk_sceAudioOutInit);
    bbios_hle_register_nid("libSceAudioOut", "ekNvsT22rsY", "sceAudioOutOpen", bbios_thunk_sceAudioOutOpen);
    bbios_hle_register_nid("libSceAudioOut", "s1--uE9mBFw", "sceAudioOutClose", bbios_thunk_sceAudioOutClose);
    bbios_hle_register_nid("libSceAudioOut", "QOQtbeDqsT4", "sceAudioOutOutput", bbios_thunk_sceAudioOutOutput);
    bbios_hle_register_nid("libSceAudioOut", "w3PdaSTSwGE", "sceAudioOutOutputs", bbios_thunk_sceAudioOutOutputs);

    /* libSceSysmodule */
    bbios_hle_register_nid("libSceSysmodule", "g8cM39EUZ6o", "sceSysmoduleLoadModule", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSysmodule", "eR2bZFAAU0Q", "sceSysmoduleUnloadModule", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSysmodule", "fMP5NHUOaMk", "sceSysmoduleIsLoaded", hle_sceSysmodule_ok);

    /* libSceRtc */
    bbios_hle_register_nid("libSceRtc", "18B2NS1y9UU", "sceRtcGetCurrentTick", hle_sceRtcGetCurrentTick);
    bbios_hle_register_nid("libSceRtc", "zO9UL3qIINQ", "sceRtcGetCurrentNetworkTick", hle_sceRtcGetCurrentTick);
    bbios_hle_register_nid("libSceRtc", "ZPD1YOKI+Kw", "sceRtcGetCurrentClockLocalTime", hle_sceRtcGetCurrentClockLocalTime);
    bbios_hle_register_nid("libSceRtc", "M1TvFst-jrM", "sceRtcConvertUtcToLocalTime", hle_sceRtcConvertTick);
    bbios_hle_register_nid("libSceRtc", "8Yr143yEnRo", "sceRtcConvertLocalTimeToUtc", hle_sceRtcConvertTick);
    bbios_hle_register_nid("libSceRtc", "8w-H19ip48I", "sceRtcGetTick", hle_sceRtcGetTick);
    bbios_hle_register_nid("libSceRtc", "ueega6v3GUw", "sceRtcSetTick", hle_sceRtcSetTick);
    bbios_hle_register_nid("libSceRtc", "CyIK-i4XdgQ", "sceRtcGetDayOfWeek", hle_sceRtcGetDayOfWeek);

    /* libSceVideoOut & libSceGnmDriver */
    bbios_hle_register_nid("libSceVideoOut", "Up36PTk687E", "sceVideoOutOpen", bbios_thunk_sceVideoOutOpen);
    bbios_hle_register_nid("libSceVideoOut", "uquVH4-Du78", "sceVideoOutClose", hle_sceVideoOutClose);
    bbios_hle_register_nid("libSceVideoOut", "CBiu4mCE1DA", "sceVideoOutSetFlipRate", hle_sceVideoOutSetFlipRate);
    bbios_hle_register_nid("libSceVideoOut", "HXzjK9yI30k", "sceVideoOutAddFlipEvent", hle_sceVideoOutAddFlipEvent);
    bbios_hle_register_nid("libSceVideoOut", "-Ozn0F1AFRg", "sceVideoOutDeleteFlipEvent", hle_sceVideoOutDeleteFlipEvent);
    bbios_hle_register_nid("libSceVideoOut", "Xru92wHJRmg", "sceVideoOutAddVblankEvent", hle_sceVideoOutAddVblankEvent);
    bbios_hle_register_nid("libSceVideoOut", "oNOQn3knW6s", "sceVideoOutDeleteVblankEvent", hle_sceVideoOutDeleteVblankEvent);
    bbios_hle_register_nid("libSceVideoOut", "i6-sR91Wt-4", "sceVideoOutSetBufferAttribute", hle_sceVideoOutSetBufferAttribute);
    bbios_hle_register_nid("libSceVideoOut", "w3BY+tAEiQY", "sceVideoOutRegisterBuffers", bbios_thunk_sceVideoOutRegisterBuffers);
    bbios_hle_register_nid("libSceVideoOut", "N5KDtkIjjJ4", "sceVideoOutUnregisterBuffers", hle_sceVideoOutUnregisterBuffers);
    bbios_hle_register_nid("libSceVideoOut", "OcQybQejHEY", "sceVideoOutGetBufferLabelAddress", hle_sceVideoOutGetBufferLabelAddress);
    bbios_hle_register_nid("libSceVideoOut", "SbU3dwp80lQ", "sceVideoOutGetFlipStatus", hle_sceVideoOutGetFlipStatus);
    bbios_hle_register_nid("libSceVideoOut", "zgXifHT9ErY", "sceVideoOutIsFlipPending", hle_sceVideoOutIsFlipPending);
    bbios_hle_register_nid("libSceVideoOut", "1FZBKy8HeNU", "sceVideoOutGetVblankStatus", hle_sceVideoOutGetVblankStatus);
    bbios_hle_register_nid("libSceVideoOut", "j6RaAUlaLv0", "sceVideoOutWaitVblank", hle_sceVideoOutWaitVblank);
    bbios_hle_register_nid("libSceVideoOut", "U2JJtSqNKZI", "sceVideoOutGetEventId", hle_sceVideoOutGetEventId);
    bbios_hle_register_nid("libSceVideoOut", "rWUTcKdkUzQ", "sceVideoOutGetEventData", hle_sceVideoOutGetEventData);
    bbios_hle_register_nid("libSceVideoOut", "Mt4QHHkxkOc", "sceVideoOutGetEventCount", hle_sceVideoOutGetEventCount);
    bbios_hle_register_nid("libSceVideoOut", "6kPnj51T62Y", "sceVideoOutGetResolutionStatus", hle_sceVideoOutGetResolutionStatus);
    bbios_hle_register_nid("libSceVideoOut", "U46NwOiJpys", "sceVideoOutSubmitFlip", bbios_thunk_sceVideoOutSubmitFlip);

    bbios_hle_register_nid("libSceGnmDriver", "29oKvKXzEZo", "sceGnmMapComputeQueue", hle_sceGnmMapComputeQueue);
    bbios_hle_register_nid("libSceGnmDriver", "bX5IbRvECXk", "sceGnmDingDong", hle_sceGnmDingDong);
    bbios_hle_register_nid("libSceGnmDriver", "ArSg-TGinhk", "sceGnmUnmapComputeQueue", hle_sceGnmUnmapComputeQueue);
    bbios_hle_register_nid("libSceGnmDriver", "KXltnCwEJHQ", "sceGnmSetCsShader", hle_sceGnmSetCsShader);
    bbios_hle_register_nid("libSceGnmDriver", "bQVd5YzCal0", "sceGnmSetPsShader", hle_sceGnmSetPsShader);
    bbios_hle_register_nid("libSceGnmDriver", "gAhCn6UiU4Y", "sceGnmSetVsShader", hle_sceGnmSetVsShader);
    bbios_hle_register_nid("libSceGnmDriver", "zwY0YV91TTI", "sceGnmSubmitCommandBuffers", bbios_thunk_sceGnmSubmitCommandBuffers);
    bbios_hle_register_nid("libSceGnmDriver", "xbxNatawohc", "sceGnmSubmitAndFlipCommandBuffers", bbios_thunk_sceGnmSubmitAndFlipCommandBuffers);
    bbios_hle_register_nid("libSceGnmDriver", "yvZ73uQUqrk", "sceGnmSubmitDone", hle_sceGnmSubmitDone);
    bbios_hle_register_nid("libSceGnmDriver", "b0xyllnVY-I", "sceGnmAddEqEvent", hle_sceGnmAddEqEvent);
    bbios_hle_register_nid("libSceGnmDriver", "PVT+fuoS9gU", "sceGnmDeleteEqEvent", hle_sceGnmDeleteEqEvent);
    bbios_hle_register_nid("libSceGnmDriver", "UoYY0DWMC0U", "sceGnmGetEqEventType", hle_sceGnmGetEqEventType);
    bbios_hle_register_nid("libSceGnmDriver", "1qXLHIpROPE", "sceGnmInsertWaitFlipDone", hle_sceGnmInsertWaitFlipDone);
    bbios_hle_register_nid("libSceGnmDriver", "b08AgtPlHPg", "sceGnmAreSubmitsAllowed", bbios_thunk_sceGnmAreSubmitsAllowed);
    bbios_hle_register_nid("libSceGnmDriver", "iCO804ZgzdA", "sceGnmValidateCommandBuffers", hle_sceGnmValidateCommandBuffers);

    /* libSceAppContentUtil / libSceAppContent (SKU & Old Hunters DLC flags) */
    bbios_hle_register_nid("libSceAppContentUtil", "R9lA82OraNs", "sceAppContentInitialize", hle_sceAppContentInitialize);
    bbios_hle_register_nid("libSceAppContentUtil", "99b82IKXpH4", "sceAppContentAppParamGetInt", hle_sceAppContentAppParamGetInt);
    bbios_hle_register_nid("libSceAppContent", "R9lA82OraNs", "sceAppContentInitialize", hle_sceAppContentInitialize);
    bbios_hle_register_nid("libSceAppContent", "99b82IKXpH4", "sceAppContentAppParamGetInt", hle_sceAppContentAppParamGetInt);

    /* libScePlayGo, libSceDiscMap, CommonDialogs & Trophies */
    bbios_hle_register_nid("libScePlayGo", "ts6GlZOKRrE", "scePlayGoInitialize", hle_scePlayGoInitialize);
    bbios_hle_register_nid("libScePlayGo", "M1Gma1ocrGE", "scePlayGoOpen", hle_scePlayGoOpen);
    bbios_hle_register_nid("libScePlayGo", "73fF1MFU8hA", "scePlayGoGetChunkId", hle_scePlayGoGetChunkId);
    bbios_hle_register_nid("libScePlayGo", "uWIYLFkkwqk", "scePlayGoGetLocus", hle_scePlayGoGetLocus);
    bbios_hle_register_nid("libScePlayGo", "4AAcTU9R3XM", "scePlayGoSetInstallSpeed", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceDiscMap", "lbQKqsERhtE", "sceDiscMapIsRequestOnHDD", hle_sceDiscMapIsRequestOnHDD);
    bbios_hle_register_nid("libSceCommonDialog", "uoUpLGNkygk", "sceCommonDialogInitialize", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceCommonDialog", "BQ3tey0JmQM", "sceCommonDialogIsUsed", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceMsgDialog", "lDqxaY1UbEo", "sceMsgDialogInitialize", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceMsgDialog", "b06Hh0DPEaE", "sceMsgDialogOpen", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceMsgDialog", "6fIC3XKt2k0", "sceMsgDialogUpdateStatus", hle_sceDialogStatusFinished);
    bbios_hle_register_nid("libSceMsgDialog", "CWVW78Qc3fI", "sceMsgDialogGetStatus", hle_sceDialogStatusFinished);
    bbios_hle_register_nid("libSceMsgDialog", "Lr8ovHH9l6A", "sceMsgDialogGetResult", hle_sceDialogGetResult);
    bbios_hle_register_nid("libSceMsgDialog", "HTrcDKlFKuM", "sceMsgDialogClose", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceMsgDialog", "ePw-kqZmelo", "sceMsgDialogTerminate", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSaveDataDialog", "s9e3+YpRnzw", "sceSaveDataDialogInitialize", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSaveDataDialog", "4tPhsP6FpDI", "sceSaveDataDialogOpen", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSaveDataDialog", "KK3Bdg1RWK0", "sceSaveDataDialogUpdateStatus", hle_sceDialogStatusFinished);
    bbios_hle_register_nid("libSceSaveDataDialog", "ERKzksauAJA", "sceSaveDataDialogGetStatus", hle_sceDialogStatusFinished);
    bbios_hle_register_nid("libSceSaveDataDialog", "kh8VmE5Wy2s", "sceSaveDataDialogGetSubStatus", hle_sceDialogStatusFinished);
    bbios_hle_register_nid("libSceSaveDataDialog", "yEiJ-qqr6Cg", "sceSaveDataDialogGetResult", hle_sceDialogGetResult);
    bbios_hle_register_nid("libSceSaveDataDialog", "fH46Lag88XY", "sceSaveDataDialogClose", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceSaveDataDialog", "YuH2FA7azqQ", "sceSaveDataDialogTerminate", hle_sceSysmodule_ok);
    bbios_hle_register_nid("libSceNpTrophy", "XbkjbobZlCY", "sceNpTrophyCreateContext", hle_sceNpTrophyCreateContext);
    bbios_hle_register_nid("libSceNpTrophy", "q7U6tEAQf7c", "sceNpTrophyCreateHandle", hle_sceNpTrophyCreateHandle);
    bbios_hle_register_nid("libSceNpTrophy", "TJCAxto9SEU", "sceNpTrophyRegisterContext", hle_sceNpTrophyRegisterContext);
}
