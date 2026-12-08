#ifndef BBIOS_GNM_GFX_DRAW_H
#define BBIOS_GNM_GFX_DRAW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bbios/gnm_compute_upload.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bbios_pm4_gfx_state {
    uint32_t shader_registers[0x200];
    uint32_t context_registers[0x400];
    uint32_t uconfig_registers[0x400];
    uint32_t primitive_type;
    uint32_t index_type;
    uint32_t num_instances;
    uint64_t index_base;
    uint32_t index_buffer_size;
} bbios_pm4_gfx_state_t;

typedef struct bbios_gfx_fullscreen_draw {
    uint32_t vs_hash;
    uint32_t ps_hash;
    uint32_t width;
    uint32_t height;
    uint64_t scene_address;
    uint32_t scene_pitch;
    uint32_t scene_padded_height;
    uint32_t scene_tile_mode;
    bool     scene_is_bgra;
    uint64_t lut_address;
    uint32_t lut_width;
    uint32_t lut_pitch;
    uint64_t target_address;
    uint32_t target_pitch;
    uint32_t target_padded_height;
    uint32_t target_tile_mode;
    bool     target_is_bgra;
    uint32_t push_constants[32];
} bbios_gfx_fullscreen_draw_t;

typedef struct bbios_gfx_scissor_rect {
    uint32_t min_x;
    uint32_t min_y;
    uint32_t max_x;
    uint32_t max_y;
} bbios_gfx_scissor_rect_t;

typedef struct bbios_gfx_viewport {
    float xscale;
    float xoffset;
    float yscale;
    float yoffset;
    bool  valid;
} bbios_gfx_viewport_t;

typedef struct bbios_gfx_generic_draw {
    uint32_t                 vs_hash;
    uint32_t                 ps_hash;
    uint64_t                 vs_address;
    uint64_t                 ps_address;
    uint32_t                 opcode;
    uint32_t                 primitive_type;
    uint32_t                 index_type;
    uint32_t                 index_count;
    uint32_t                 num_instances;
    uint64_t                 index_base;
    bool                     is_indexed;
    uint64_t                 cb0_address;
    uint32_t                 cb0_pitch;
    uint32_t                 cb0_slice;
    uint32_t                 cb0_info;
    uint32_t                 cb0_attrib;
    uint32_t                 cb0_width;
    uint32_t                 cb0_height;
    bool                     has_color_target;
    uint32_t                 db_z_info;
    bbios_gfx_scissor_rect_t scissor_rect;
    uint32_t                 vs_user_data[16];
    uint32_t                 ps_user_data[16];
    bbios_gfx_viewport_t     viewport;
} bbios_gfx_generic_draw_t;

void bbios_pm4_gfx_reset_state(bbios_pm4_gfx_state_t *state);
void bbios_pm4_gfx_apply_register_packet(
    bbios_pm4_gfx_state_t *state,
    uint32_t               opcode,
    const uint32_t        *packet,
    size_t                 words
);

bool bbios_read_orbshdr_hash(
    bbios_guest_read_fn read,
    void               *context,
    uint64_t            program_address,
    uint32_t           *out_hash,
    uint32_t           *out_upper
);

bool bbios_decode_fullscreen_draw(
    const bbios_pm4_gfx_state_t *state,
    uint32_t                     opcode,
    uint32_t                     vertex_count,
    uint32_t                     initiator,
    bbios_guest_read_fn          read,
    void                        *context,
    bbios_gfx_fullscreen_draw_t *out_draw
);

bool bbios_decode_generic_draw(
    const bbios_pm4_gfx_state_t *state,
    uint32_t                     opcode,
    uint32_t                     arg1,
    uint32_t                     arg2,
    bbios_guest_read_fn          read,
    void                        *context,
    bbios_gfx_generic_draw_t    *out_draw
);

size_t bbios_rgba8_2d_tiled_byte_size(
    uint32_t pitch,
    uint32_t padded_height,
    uint32_t tile_mode
);

bool bbios_detile_rgba8_2d(
    const uint8_t *tiled,
    size_t         tiled_bytes,
    uint32_t       width,
    uint32_t       height,
    uint32_t       pitch,
    uint32_t       padded_height,
    uint32_t       tile_mode,
    bool           swap_rb,
    uint8_t       *linear_out
);

bool bbios_tile_rgba8_2d(
    const uint8_t *linear,
    uint32_t       width,
    uint32_t       height,
    uint32_t       pitch,
    uint32_t       padded_height,
    uint32_t       tile_mode,
    bool           swap_rb,
    uint8_t       *tiled_out,
    size_t         tiled_bytes
);

bool bbios_detile_lut_r32_1d_array(
    const uint8_t *tiled_lut,
    size_t         tiled_bytes,
    uint32_t       lut_width,
    uint32_t       lut_pitch,
    uint8_t       *linear_out
);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_GNM_GFX_DRAW_H */
