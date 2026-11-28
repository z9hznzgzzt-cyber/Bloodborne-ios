#ifndef BBIOS_GNM_COMPUTE_UPLOAD_H
#define BBIOS_GNM_COMPUTE_UPLOAD_H

#include "bbios/gnm_compute_queue.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bbios_upload_kind {
    BBIOS_UPLOAD_R32_ROW,
    BBIOS_UPLOAD_R8_VOLUME,
    BBIOS_UPLOAD_RGBA8,
    BBIOS_UPLOAD_RGBA8_ARRAY,
    BBIOS_UPLOAD_RGBA8_CLEAR,
    BBIOS_UPLOAD_RG32,
    BBIOS_UPLOAD_R8,
    BBIOS_UPLOAD_RGBA32
} bbios_upload_kind_t;

typedef bool (*bbios_guest_read_fn)(void *, uint64_t, void *, size_t);
typedef bool (*bbios_guest_write_fn)(void *, uint64_t, const void *, size_t);

typedef struct bbios_compute_upload {
    bbios_upload_kind_t kind;
    uint32_t shader_hash, variant;
    uint32_t width, height, depth, texel_bytes, count, start, groups;
    uint32_t pitch;
    uint64_t input_address, image_address;
    uint32_t constants[8];
} bbios_compute_upload_t;

/* Decode the boot-time upload variants. Unknown shaders and layouts fail closed. */
bool bbios_decode_compute_upload(const bbios_pm4_dispatch_t *dispatch,
                                 const bbios_pm4_compute_state_t *registers,
                                 bbios_guest_read_fn read, void *context,
                                 bbios_compute_upload_t *upload);

/* Commit tightly packed GPU output for the written span and preserve surrounding texels. */
bool bbios_commit_compute_upload(const bbios_compute_upload_t *upload, const void *linear,
                                 bbios_guest_read_fn read, bbios_guest_write_fn write, void *context);

typedef struct bbios_compute_buffer_fill {
    uint32_t shader_hash;
    uint32_t groups;
    uint64_t src_address;
    uint64_t dst_address;
    size_t   dst_bytes;
    uint32_t clear_words[4];
} bbios_compute_buffer_fill_t;

bool bbios_decode_compute_buffer_fill(
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *registers,
    bbios_guest_read_fn              read,
    void                            *context,
    bbios_compute_buffer_fill_t     *out_fill
);

typedef struct bbios_compute_scatter_copy {
    uint32_t shader_hash;
    uint32_t groups;
    uint32_t dst_limit_dwords;
    uint64_t cmd_address;
    size_t   cmd_bytes;
    uint64_t src_address;
    size_t   src_bytes;
    uint64_t dst_address;
    size_t   dst_bytes;
} bbios_compute_scatter_copy_t;

bool bbios_decode_compute_scatter_copy(
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *registers,
    bbios_guest_read_fn              read,
    void                            *context,
    bbios_compute_scatter_copy_t    *out_copy
);

#ifdef __cplusplus
}
#endif
#endif
