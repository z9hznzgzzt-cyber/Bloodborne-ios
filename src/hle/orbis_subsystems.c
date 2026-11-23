#include "orbis_hle_internal.h"
#if defined(BBIOS_HAS_METAL_BACKEND)
#include "bbios/bbios_gpu_metal.h"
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
#define BBIOS_SYSTEM_SERVICE_ERROR_NO_EVENT    0x80A10006ULL
#define BBIOS_MAX_AUDIO_PORTS                  8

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
    char     mount_point[16]; /* e.g. "/savedata0" */
    uint64_t required_blocks;
    uint32_t unused;
    uint32_t mount_status;
    uint8_t  reserved[32];
} bbios_savedata_mount_result_t;
#pragma pack(pop)

_Static_assert(sizeof(bbios_orbis_pad_data_t) == 120, "Orbis ScePadData must be 120 bytes");
_Static_assert(sizeof(bbios_savedata_mount_result_t) == 64, "Orbis SceSaveDataMountResult must be 64 bytes");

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
static bool               g_splash_hidden   = false;
static bool               g_savedata_mounted = false;
static atomic_flag        g_compute_queue_lock = ATOMIC_FLAG_INIT;
static bbios_gnm_compute_queue_t g_compute_queues[64];
static _Atomic(bbios_gnm_compute_notify_fn) g_compute_notify;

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
    g_splash_hidden    = false;
    g_savedata_mounted = false;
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
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePadOpen(
    uint64_t user_id, uint64_t type, uint64_t index,
    uint64_t param_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)user_id; (void)type; (void)index; (void)param_ptr; (void)r8; (void)r9; (void)ctx;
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
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSystemServiceGetStatus(
    uint64_t status_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    uint8_t *st = (uint8_t *)(uintptr_t)status_ptr;
    memset(st, 0, 64);
    /* Reflect whether splash screen has already been hidden (isOutOfVrPlayAreaOrSplashCleared) */
    st[16] = g_splash_hidden ? 1U : 0U;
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
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceUserServiceGetInitialUser(
    uint64_t out_user_id_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_user_id_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(int32_t *)(uintptr_t)out_user_id_ptr = BBIOS_DEFAULT_USER_ID;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceUserServiceGetLoginUserIdList(
    uint64_t list_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (list_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    int32_t *ids = (int32_t *)(uintptr_t)list_ptr;
    ids[0] = BBIOS_DEFAULT_USER_ID;
    ids[1] = -1;
    ids[2] = -1;
    ids[3] = -1;
    return BBIOS_ORBIS_OK;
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
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceSaveDataMount2(
    uint64_t mount_req_ptr, uint64_t mount_res_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)mount_req_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (mount_res_ptr == 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    ensure_directory_hierarchy(bbios_hle_get_savedata_path());

    bbios_savedata_mount_result_t *res = (bbios_savedata_mount_result_t *)(uintptr_t)mount_res_ptr;
    memset(res, 0, sizeof(*res));
    snprintf(res->mount_point, sizeof(res->mount_point), "/savedata0");
    res->required_blocks = 0;
    res->mount_status    = 1U; /* SCE_SAVE_DATA_MOUNT_STATUS_CREATED */
    g_savedata_mounted   = true;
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
        memset((void *)(uintptr_t)res_ptr, 0, 64);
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
    return 1ULL; /* Primary VideoOut handle */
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
    (void)handle; (void)start_index; (void)addrs_ptr; (void)buffer_num; (void)attr_ptr; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceVideoOutSubmitFlip(
    uint64_t handle, uint64_t buf_index, uint64_t flip_mode,
    uint64_t flip_arg, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)handle; (void)buf_index; (void)flip_mode; (void)flip_arg; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceVideoOut_ok(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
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
    (void)handle; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (status_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    memset((void *)(uintptr_t)status_ptr, 0, 48U);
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

uint64_t bbios_thunk_sceGnmSubmitCommandBuffers(
    uint64_t count, uint64_t dcb_addrs, uint64_t dcb_sizes,
    uint64_t ccb_addrs, uint64_t ccb_sizes, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r9; (void)ctx;
    if ((uint32_t)count == 0) return BBIOS_ORBIS_OK;
    if (!dcb_addrs || !dcb_sizes || (!ccb_addrs != !ccb_sizes)) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(BBIOS_HAS_METAL_BACKEND)
    const int rc = bbios_gpu_submit_gnm_command_buffers((uint32_t)count,
        (const void *const *)(uintptr_t)dcb_addrs, (const uint32_t *)(uintptr_t)dcb_sizes,
        (const void *const *)(uintptr_t)ccb_addrs, (const uint32_t *)(uintptr_t)ccb_sizes);
    if (rc != 0) return BBIOS_ORBIS_ERROR_EINVAL;
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceGnmSubmitAndFlipCommandBuffers(
    uint64_t count, uint64_t dcb_addrs, uint64_t dcb_sizes,
    uint64_t ccb_addrs, uint64_t ccb_sizes, uint64_t video_handle, bbios_x64_context_t *ctx
) {
    return bbios_thunk_sceGnmSubmitCommandBuffers(count, dcb_addrs, dcb_sizes,
                                                  ccb_addrs, ccb_sizes, video_handle, ctx);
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
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceAppContentAppParamGetInt(
    uint64_t param_id, uint64_t out_value_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_value_ptr != 0ULL) {
        /* param_id 0 = SKU_FLAG -> 3 (SCE_APP_CONTENT_APPPARAM_SKU_FLAG_FULL, GOTY + Old Hunters) */
        *(int32_t *)(uintptr_t)out_value_ptr = (param_id == 0ULL) ? 3 : 0;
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

    /* libSceSystemService */
    bbios_hle_register_nid("libSceSystemService", "Vo5V8KAwCmk", "sceSystemServiceHideSplashScreen", bbios_thunk_sceSystemServiceHideSplashScreen);
    bbios_hle_register_nid("libSceSystemService", "rPo6tV8D9bM", "sceSystemServiceGetStatus", bbios_thunk_sceSystemServiceGetStatus);
    bbios_hle_register_nid("libSceSystemService", "656LMQSrg6U", "sceSystemServiceReceiveEvent", bbios_thunk_sceSystemServiceReceiveEvent);

    /* libSceUserService */
    bbios_hle_register_nid("libSceUserService", "j3YMu1MVNNo", "sceUserServiceInitialize", bbios_thunk_sceUserServiceInitialize);
    bbios_hle_register_nid("libSceUserService", "CdWp0oHWGr0", "sceUserServiceGetInitialUser", bbios_thunk_sceUserServiceGetInitialUser);
    bbios_hle_register_nid("libSceUserService", "fPhymKNvK-A", "sceUserServiceGetLoginUserIdList", bbios_thunk_sceUserServiceGetLoginUserIdList);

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
    bbios_hle_register_nid("libSceVideoOut", "uquVH4-Du78", "sceVideoOutClose", hle_sceVideoOut_ok);
    bbios_hle_register_nid("libSceVideoOut", "CBiu4mCE1DA", "sceVideoOutSetFlipRate", hle_sceVideoOut_ok);
    bbios_hle_register_nid("libSceVideoOut", "HXzjK9yI30k", "sceVideoOutAddFlipEvent", hle_sceVideoOut_ok);
    bbios_hle_register_nid("libSceVideoOut", "i6-sR91Wt-4", "sceVideoOutSetBufferAttribute", hle_sceVideoOutSetBufferAttribute);
    bbios_hle_register_nid("libSceVideoOut", "w3BY+tAEiQY", "sceVideoOutRegisterBuffers", bbios_thunk_sceVideoOutRegisterBuffers);
    bbios_hle_register_nid("libSceVideoOut", "SbU3dwp80lQ", "sceVideoOutGetFlipStatus", hle_sceVideoOutGetFlipStatus);
    bbios_hle_register_nid("libSceVideoOut", "6kPnj51T62Y", "sceVideoOutGetResolutionStatus", hle_sceVideoOutGetResolutionStatus);
    bbios_hle_register_nid("libSceVideoOut", "U46NwOiJpys", "sceVideoOutSubmitFlip", bbios_thunk_sceVideoOutSubmitFlip);

    bbios_hle_register_nid("libSceGnmDriver", "29oKvKXzEZo", "sceGnmMapComputeQueue", hle_sceGnmMapComputeQueue);
    bbios_hle_register_nid("libSceGnmDriver", "bX5IbRvECXk", "sceGnmDingDong", hle_sceGnmDingDong);
    bbios_hle_register_nid("libSceGnmDriver", "ArSg-TGinhk", "sceGnmUnmapComputeQueue", hle_sceGnmUnmapComputeQueue);
    bbios_hle_register_nid("libSceGnmDriver", "KXltnCwEJHQ", "sceGnmSetCsShader", hle_sceGnmSetCsShader);
    bbios_hle_register_nid("libSceGnmDriver", "zwY0YV91TTI", "sceGnmSubmitCommandBuffers", bbios_thunk_sceGnmSubmitCommandBuffers);
    bbios_hle_register_nid("libSceGnmDriver", "xbxNatawohc", "sceGnmSubmitAndFlipCommandBuffers", bbios_thunk_sceGnmSubmitAndFlipCommandBuffers);
    bbios_hle_register_nid("libSceGnmDriver", "b08AgtPlHPg", "sceGnmAreSubmitsAllowed", bbios_thunk_sceGnmAreSubmitsAllowed);
    bbios_hle_register_nid("libSceGnmDriver", "iCO804ZgzdA", "sceGnmValidateCommandBuffers", hle_sceGnmValidateCommandBuffers);

    /* libSceAppContentUtil / libSceAppContent (SKU & Old Hunters DLC flags) */
    bbios_hle_register_nid("libSceAppContentUtil", "R9lA82OraNs", "sceAppContentInitialize", hle_sceAppContentInitialize);
    bbios_hle_register_nid("libSceAppContentUtil", "99b82IKXpH4", "sceAppContentAppParamGetInt", hle_sceAppContentAppParamGetInt);
    bbios_hle_register_nid("libSceAppContent", "R9lA82OraNs", "sceAppContentInitialize", hle_sceAppContentInitialize);
    bbios_hle_register_nid("libSceAppContent", "99b82IKXpH4", "sceAppContentAppParamGetInt", hle_sceAppContentAppParamGetInt);
}
