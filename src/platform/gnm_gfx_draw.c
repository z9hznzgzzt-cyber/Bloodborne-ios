#include "bbios/gnm_gfx_draw.h"

#include <string.h>

void bbios_pm4_gfx_reset_state(bbios_pm4_gfx_state_t *state) {
    if (!state) return;
    memset(state, 0, sizeof(*state));
    state->num_instances = 1U;
}

void bbios_pm4_gfx_apply_register_packet(
    bbios_pm4_gfx_state_t *state,
    uint32_t               opcode,
    const uint32_t        *packet,
    size_t                 words
) {
    if (!state || !packet) return;
    switch (opcode) {
        case 0x12U: /* CLEAR_STATE */
            bbios_pm4_gfx_reset_state(state);
            break;
        case 0x69U: /* SET_CONTEXT_REG */
            if (words >= 3U) {
                uint32_t first = packet[1] & 0xFFFFU;
                for (size_t i = 2U; i < words; ++i) {
                    size_t reg = (size_t)first + (i - 2U);
                    if (reg < sizeof(state->context_registers) / sizeof(state->context_registers[0])) {
                        state->context_registers[reg] = packet[i];
                    }
                }
            }
            break;
        case 0x76U: /* SET_SH_REG */
            if (words >= 3U) {
                uint32_t first = packet[1] & 0xFFFFU;
                for (size_t i = 2U; i < words; ++i) {
                    size_t reg = (size_t)first + (i - 2U);
                    if (reg < sizeof(state->shader_registers) / sizeof(state->shader_registers[0])) {
                        state->shader_registers[reg] = packet[i];
                    }
                }
            }
            break;
        case 0x79U: /* SET_UCONFIG_REG */
            if (words >= 3U) {
                uint32_t first = packet[1] & 0xFFFFU;
                for (size_t i = 2U; i < words; ++i) {
                    size_t reg = (size_t)first + (i - 2U);
                    if (reg < sizeof(state->uconfig_registers) / sizeof(state->uconfig_registers[0])) {
                        state->uconfig_registers[reg] = packet[i];
                    }
                    if (reg == 0x242U) {
                        state->primitive_type = packet[i] & 0x3FU;
                    }
                }
            }
            break;
        case 0x2AU: /* INDEX_TYPE */
            if (words >= 2U) state->index_type = packet[1];
            break;
        case 0x2FU: /* NUM_INSTANCES */
            if (words >= 2U) state->num_instances = packet[1] ? packet[1] : 1U;
            break;
        case 0x26U: /* INDEX_BASE */
            if (words >= 3U) {
                state->index_base = (((uint64_t)(packet[2] & 0xFFFFU)) << 32) | (packet[1] & ~1U);
            }
            break;
        case 0x32U: /* INDEX_BUFFER_SIZE */
            if (words >= 2U) state->index_buffer_size = packet[1];
            break;
        default:
            break;
    }
}

bool bbios_read_orbshdr_hash(
    bbios_guest_read_fn read,
    void               *context,
    uint64_t            program_address,
    uint32_t           *out_hash,
    uint32_t           *out_upper
) {
    if (!read || !program_address || !out_hash) return false;
    uint32_t header[2];
    uint32_t metadata[8];
    if (!read(context, program_address, header, sizeof(header)) || header[0] != 0xBEEB03FFU) {
        return false;
    }
    uint64_t offset = ((uint64_t)header[1] + 1ULL) * 8ULL;
    if (offset > 256ULL * 1024ULL || program_address > UINT64_MAX - offset - sizeof(metadata)) {
        return false;
    }
    if (!read(context, program_address + offset, metadata, sizeof(metadata))) {
        return false;
    }
    const uint32_t *info = metadata;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) ++info;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) return false;
    *out_hash = info[4];
    if (out_upper) *out_upper = info[5];
    return true;
}

bool bbios_decode_fullscreen_draw(
    const bbios_pm4_gfx_state_t *state,
    uint32_t                     opcode,
    uint32_t                     vertex_count,
    uint32_t                     initiator,
    bbios_guest_read_fn          read,
    void                        *context,
    bbios_gfx_fullscreen_draw_t *out_draw
) {
    if (!state || !read || !out_draw) return false;
    if (opcode != 0x2DU || vertex_count != 3U || initiator != 2U || state->primitive_type != 17U) {
        return false;
    }

    const uint32_t *sh  = state->shader_registers;
    const uint32_t *ctx = state->context_registers;

    uint64_t vs_addr = ((((uint64_t)(sh[0x49] & 0xFFU)) << 32) | sh[0x48]) << 8;
    uint64_t ps_addr = ((((uint64_t)(sh[0x09] & 0xFFU)) << 32) | sh[0x08]) << 8;
    uint32_t vs_hash = 0U, vs_hi = 0U, ps_hash = 0U, ps_hi = 0U;
    if (!bbios_read_orbshdr_hash(read, context, vs_addr, &vs_hash, &vs_hi) ||
        !bbios_read_orbshdr_hash(read, context, ps_addr, &ps_hash, &ps_hi)) {
        return false;
    }
    if (vs_hi != 0U || ps_hi != 0U || vs_hash != 0x89CDA9E4U || ps_hash != 0x38D65B32U) {
        return false;
    }

    /* Decode CB_COLOR0 (context + 0x318) */
    const uint32_t *cb = ctx + 0x318U;
    if (cb[0] == 0U) return false;
    uint32_t cb_format     = (cb[4] >> 2) & 0x1FU;
    uint32_t cb_linear_gen = (cb[4] >> 7) & 1U;
    uint32_t cb_comp_swap  = (cb[4] >> 11) & 0x3U;
    if (cb_format != 10U || (cb_comp_swap != 0U && cb_comp_swap != 1U)) {
        return false;
    }
    uint32_t cb_pitch  = ((cb[1] & 0x7FFU) + 1U) * 8U;
    uint32_t cb_slices = ((cb[2] & 0x3FFFFFU) + 1U) * 64U;
    if (cb_pitch == 0U || (cb_slices % cb_pitch) != 0U) return false;
    uint32_t cb_padded_h = cb_slices / cb_pitch;
    uint32_t cb_tile     = cb_linear_gen ? 31U : (cb[5] & 0x1FU);

    /* Scissor dimensions (PA_SC_GENERIC_SCISSOR_BR @ context[0x0d]) */
    uint32_t width  = ctx[0x0DU] & 0x7FFFU;
    uint32_t height = (ctx[0x0DU] >> 16) & 0x7FFFU;
    if (width == 0U || height == 0U || width > 4096U || height > 4096U ||
        cb_pitch < width || cb_padded_h < height) {
        return false;
    }

    /* Scene texture descriptor at SPI_SHADER_USER_DATA_PS_4..11 (sh + 0x10) */
    const uint32_t *user  = sh + 0x0CU;
    const uint32_t *scene = user + 4U;
    uint32_t scene_fmt   = (scene[1] >> 20) & 0x3FU;
    uint32_t scene_type  = scene[3] >> 28;
    uint32_t scene_tile  = (scene[3] >> 20) & 0x1FU;
    uint32_t scene_swiz  = scene[3] & 0xFFFU;
    uint32_t scene_w     = (scene[2] & 0x3FFFU) + 1U;
    uint32_t scene_h     = ((scene[2] >> 14) & 0x3FFFU) + 1U;
    uint32_t scene_pitch = ((scene[4] >> 13) & 0x3FFFU) + 1U;
    uint64_t scene_addr  = ((((uint64_t)(scene[1] & 0x3FU)) << 32) | scene[0]) << 8;
    if (!scene_addr || scene_fmt != 10U || scene_type != 9U ||
        scene_w != width || scene_h != height ||
        scene_pitch < scene_w || scene_pitch > 4096U ||
        (scene_swiz != 0xF2EU && scene_swiz != 0xFACU)) {
        return false;
    }
    uint32_t scene_padded_h = (scene_tile == 14U || scene_tile == 10U)
        ? ((scene_h + 63U) & ~63U)
        : ((scene_tile == 13U || scene_tile == 9U) ? ((scene_h + 7U) & ~7U) : scene_h);

    /* 1D-Array LUT descriptor via table pointer at user[2..3] */
    uint64_t table_ptr = (((uint64_t)(user[3] & 0xFFFFU)) << 32) | user[2];
    uint32_t lookup[8];
    if (!table_ptr || !read(context, table_ptr, lookup, sizeof(lookup))) {
        return false;
    }
    uint32_t lut_fmt   = (lookup[1] >> 20) & 0x3FU;
    uint32_t lut_num   = (lookup[1] >> 26) & 0xFU;
    uint32_t lut_type  = lookup[3] >> 28;
    uint32_t lut_tile  = (lookup[3] >> 20) & 0x1FU;
    uint32_t lut_w     = (lookup[2] & 0x3FFFU) + 1U;
    uint32_t lut_h     = ((lookup[2] >> 14) & 0x3FFFU) + 1U;
    uint32_t lut_depth = (lookup[4] & 0x1FFFU) + 1U;
    uint32_t lut_pitch = ((lookup[4] >> 13) & 0x3FFFU) + 1U;
    uint64_t lut_addr  = ((((uint64_t)(lookup[1] & 0x3FU)) << 32) | lookup[0]) << 8;
    if (!lut_addr || lut_fmt != 4U || lut_num != 7U || lut_type != 12U || lut_tile != 13U ||
        lut_h != 1U || lut_depth != 3U || lut_w != 1025U || lut_pitch < lut_w || (lut_pitch % 8U) != 0U) {
        return false;
    }

    memset(out_draw, 0, sizeof(*out_draw));
    out_draw->vs_hash              = vs_hash;
    out_draw->ps_hash              = ps_hash;
    out_draw->width                = width;
    out_draw->height               = height;
    out_draw->scene_address        = scene_addr;
    out_draw->scene_pitch          = scene_pitch;
    out_draw->scene_padded_height  = scene_padded_h;
    out_draw->scene_tile_mode      = scene_tile;
    out_draw->scene_is_bgra        = (scene_swiz == 0xF2EU);
    out_draw->lut_address          = lut_addr;
    out_draw->lut_width            = lut_w;
    out_draw->lut_pitch            = lut_pitch;
    out_draw->target_address       = ((uint64_t)cb[0]) << 8;
    out_draw->target_pitch         = cb_pitch;
    out_draw->target_padded_height = cb_padded_h;
    out_draw->target_tile_mode     = cb_tile;
    out_draw->target_is_bgra       = (cb_comp_swap == 1U);
    out_draw->push_constants[0]    = ctx[0x110U];
    out_draw->push_constants[1]    = ctx[0x112U];
    out_draw->push_constants[2]    = ctx[0x10FU];
    out_draw->push_constants[3]    = ctx[0x111U];
    return true;
}

static bool u32_is_finite_f32(uint32_t bits) {
    return (bits & 0x7F800000U) != 0x7F800000U;
}

static bool extract_scissor_pair(uint32_t tl, uint32_t br, bbios_gfx_scissor_rect_t *out) {
    uint32_t min_x = tl & 0x7FFFU;
    uint32_t min_y = (tl >> 16) & 0x7FFFU;
    uint32_t max_x = br & 0x7FFFU;
    uint32_t max_y = (br >> 16) & 0x7FFFU;
    if (max_x <= min_x || max_y <= min_y) {
        return false;
    }
    out->min_x = min_x;
    out->min_y = min_y;
    out->max_x = max_x;
    out->max_y = max_y;
    return true;
}

static bool decode_scissor_rect(const uint32_t *ctx, bbios_gfx_scissor_rect_t *out) {
    if (ctx[0x0DU] != 0U) {
        if (!extract_scissor_pair(ctx[0x0CU], ctx[0x0DU], out)) {
            return false;
        }
        if (ctx[0x91U] != 0U) {
            bbios_gfx_scissor_rect_t generic;
            if (!extract_scissor_pair(ctx[0x90U], ctx[0x91U], &generic)) {
                return false;
            }
            if (generic.min_x > out->min_x) out->min_x = generic.min_x;
            if (generic.min_y > out->min_y) out->min_y = generic.min_y;
            if (generic.max_x < out->max_x) out->max_x = generic.max_x;
            if (generic.max_y < out->max_y) out->max_y = generic.max_y;
            if (out->max_x <= out->min_x || out->max_y <= out->min_y) {
                return false;
            }
        }
        return true;
    }
    if (ctx[0x91U] != 0U) {
        return extract_scissor_pair(ctx[0x90U], ctx[0x91U], out);
    }
    if (ctx[0x82U] != 0U) {
        return extract_scissor_pair(ctx[0x81U], ctx[0x82U], out);
    }
    return false;
}

static void decode_viewport(const uint32_t *ctx, bbios_gfx_viewport_t *out) {
    uint32_t xs = ctx[0x10FU];
    uint32_t xo = ctx[0x110U];
    uint32_t ys = ctx[0x111U];
    uint32_t yo = ctx[0x112U];
    if ((xs != 0U || ys != 0U) &&
        u32_is_finite_f32(xs) && u32_is_finite_f32(xo) &&
        u32_is_finite_f32(ys) && u32_is_finite_f32(yo)) {
        memcpy(&out->xscale,  &xs, sizeof(float));
        memcpy(&out->xoffset, &xo, sizeof(float));
        memcpy(&out->yscale,  &ys, sizeof(float));
        memcpy(&out->yoffset, &yo, sizeof(float));
        out->valid = true;
    }
}

bool bbios_decode_generic_draw(
    const bbios_pm4_gfx_state_t *state,
    uint32_t                     opcode,
    uint32_t                     arg1,
    uint32_t                     arg2,
    bbios_guest_read_fn          read,
    void                        *context,
    bbios_gfx_generic_draw_t    *out_draw
) {
    if (!state || !read || !out_draw) return false;

    bool is_indexed = false;
    switch (opcode) {
        case 0x2DU: /* DRAW_INDEX_AUTO */
            if (arg1 == 0U || (arg2 != 0U && (arg2 & 3U) != 2U)) {
                return false;
            }
            is_indexed = false;
            break;
        case 0x27U: /* DRAW_INDEX_2 */
        case 0x28U: /* DRAW_INDEX_OFFSET_2 */
            if (arg1 == 0U || (arg2 & 3U) != 0U ||
                state->index_base == 0ULL || (state->index_type & 3U) > 1U) {
                return false;
            }
            if (state->index_buffer_size != 0U && arg1 > state->index_buffer_size) {
                return false;
            }
            is_indexed = true;
            break;
        default:
            return false;
    }

    uint32_t prim_type = state->primitive_type
        ? state->primitive_type
        : (state->uconfig_registers[0x242U] & 0x3FU);
    if (prim_type == 0U) {
        return false;
    }

    const uint32_t *sh  = state->shader_registers;
    const uint32_t *ctx = state->context_registers;

    uint64_t vs_addr = ((((uint64_t)(sh[0x49] & 0xFFU)) << 32) | sh[0x48]) << 8;
    uint64_t ps_addr = ((((uint64_t)(sh[0x09] & 0xFFU)) << 32) | sh[0x08]) << 8;
    if (vs_addr == 0ULL) {
        return false;
    }

    uint32_t vs_hash = 0U;
    if (!bbios_read_orbshdr_hash(read, context, vs_addr, &vs_hash, NULL)) {
        return false;
    }

    uint32_t ps_hash = 0U;
    if (ps_addr != 0ULL && !bbios_read_orbshdr_hash(read, context, ps_addr, &ps_hash, NULL)) {
        return false;
    }

    bbios_gfx_generic_draw_t result;
    memset(&result, 0, sizeof(result));

    if (!decode_scissor_rect(ctx, &result.scissor_rect)) {
        return false;
    }

    result.db_z_info = ctx[0x10U];
    const uint32_t *cb = ctx + 0x318U;
    if (cb[0] != 0U) {
        uint32_t cb_pitch  = ((cb[1] & 0x7FFU) + 1U) * 8U;
        uint32_t cb_slices = ((cb[2] & 0x3FFFFFU) + 1U) * 64U;
        if (cb_pitch == 0U || (cb_slices % cb_pitch) != 0U) {
            return false;
        }
        uint32_t cb_height = cb_slices / cb_pitch;
        if (cb_height == 0U || cb_pitch > 16384U || cb_height > 16384U) {
            return false;
        }
        result.has_color_target = true;
        result.cb0_address      = ((uint64_t)cb[0]) << 8;
        result.cb0_pitch        = cb_pitch;
        result.cb0_slice        = cb_slices;
        result.cb0_info         = cb[4];
        result.cb0_attrib       = cb[5];
        result.cb0_width        = cb_pitch;
        result.cb0_height       = cb_height;
    } else if ((result.db_z_info & 0x7U) == 0U) {
        return false;
    }

    result.vs_hash        = vs_hash;
    result.ps_hash        = ps_hash;
    result.vs_address     = vs_addr;
    result.ps_address     = ps_addr;
    result.opcode         = opcode;
    result.primitive_type = prim_type;
    result.index_type     = is_indexed ? state->index_type : 0U;
    result.index_count    = arg1;
    result.num_instances  = state->num_instances ? state->num_instances : 1U;
    result.index_base     = is_indexed ? state->index_base : 0ULL;
    result.is_indexed     = is_indexed;

    memcpy(result.vs_user_data, sh + 0x4CU, sizeof(result.vs_user_data));
    if (ps_addr != 0ULL) {
        memcpy(result.ps_user_data, sh + 0x0CU, sizeof(result.ps_user_data));
    }
    decode_viewport(ctx, &result.viewport);

    *out_draw = result;
    return true;
}

static size_t compute_rgba8_2d_texel_offset(uint32_t x, uint32_t y, uint32_t pitch, uint32_t tile_mode) {
    if (tile_mode == 8U || tile_mode == 31U) {
        return (size_t)y * pitch + x;
    }
    uint32_t x0 = x & 1U;
    uint32_t x1 = (x >> 1) & 1U;
    uint32_t x2 = (x >> 2) & 1U;
    uint32_t y0 = y & 1U;
    uint32_t y1 = (y >> 1) & 1U;
    uint32_t y2 = (y >> 2) & 1U;
    bool display_micro = (tile_mode == 9U || tile_mode == 10U || tile_mode == 11U || tile_mode == 12U);
    uint32_t pixel_index = display_micro
        ? (x0 | (x1 << 1) | (y0 << 2) | (x2 << 3) | (y1 << 4) | (y2 << 5))
        : (x0 | (y0 << 1) | (x1 << 2) | (y1 << 3) | (x2 << 4) | (y2 << 5));

    if (tile_mode == 9U || tile_mode == 13U) {
        /* 1D Micro-tiled (8x8 micro-tiles) */
        size_t tile_idx = (size_t)(y / 8U) * (pitch / 8U) + (x / 8U);
        return tile_idx * 64U + pixel_index;
    }

    /* 2D Macro-tiled Liverpool P8_32x32_16x16, Mode_1x1_16 (32bpp, 1xAA: 128x64 macro-tiles) */
    uint32_t tx = x >> 3;
    uint32_t ty = y >> 3;
    uint32_t p0 = (tx & 1U) ^ (ty & 1U) ^ ((tx >> 1) & 1U);
    uint32_t p1 = ((tx >> 1) & 1U) ^ ((ty >> 1) & 1U);
    uint32_t p2 = ((tx >> 2) & 1U) ^ ((ty >> 2) & 1U);
    uint32_t pipe = p0 | (p1 << 1) | (p2 << 2);

    uint32_t bx = x >> 6;
    uint32_t by = y >> 3;
    uint32_t b0 = (bx & 1U) ^ ((by >> 3) & 1U);
    uint32_t b1 = ((bx >> 1) & 1U) ^ ((by >> 2) & 1U) ^ ((by >> 3) & 1U);
    uint32_t b2 = ((bx >> 2) & 1U) ^ ((by >> 1) & 1U);
    uint32_t b3 = ((bx >> 3) & 1U) ^ (by & 1U);
    uint32_t bank = (b0 | (b1 << 1) | (b2 << 2) | (b3 << 3)) & 15U;

    size_t macro_tiles_per_row = pitch / 128U;
    size_t macro_tile_index = (size_t)(y / 64U) * macro_tiles_per_row + (x / 128U);
    size_t byte_offset = ((size_t)pixel_index * 4U) | ((size_t)pipe << 8) |
                         ((size_t)bank << 11) | (macro_tile_index << 15);
    return byte_offset / 4U;
}

size_t bbios_rgba8_2d_tiled_byte_size(uint32_t pitch, uint32_t padded_height, uint32_t tile_mode) {
    if (pitch == 0U || padded_height == 0U) return 0U;
    if (tile_mode == 10U || tile_mode == 14U) {
        if ((pitch % 128U) != 0U || (padded_height % 64U) != 0U) return 0U;
    } else if (tile_mode == 9U || tile_mode == 13U) {
        if ((pitch % 8U) != 0U || (padded_height % 8U) != 0U) return 0U;
    } else if (tile_mode != 8U && tile_mode != 31U) {
        return 0U;
    }
    return (size_t)pitch * padded_height * 4U;
}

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
) {
    size_t needed = bbios_rgba8_2d_tiled_byte_size(pitch, padded_height, tile_mode);
    if (!tiled || !linear_out || needed == 0U || tiled_bytes < needed ||
        width == 0U || height == 0U || width > pitch || height > padded_height) {
        return false;
    }
    size_t max_texels = needed / 4U;
    for (uint32_t y = 0U; y < height; ++y) {
        uint8_t *dst_row = linear_out + (size_t)y * width * 4U;
        for (uint32_t x = 0U; x < width; ++x) {
            size_t t_idx = compute_rgba8_2d_texel_offset(x, y, pitch, tile_mode);
            if (t_idx >= max_texels) return false;
            const uint8_t *src = tiled + t_idx * 4U;
            uint8_t *dst = dst_row + (size_t)x * 4U;
            if (swap_rb) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = src[3];
            } else {
                memcpy(dst, src, 4U);
            }
        }
    }
    return true;
}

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
) {
    size_t needed = bbios_rgba8_2d_tiled_byte_size(pitch, padded_height, tile_mode);
    if (!linear || !tiled_out || needed == 0U || tiled_bytes < needed ||
        width == 0U || height == 0U || width > pitch || height > padded_height) {
        return false;
    }
    size_t max_texels = needed / 4U;
    for (uint32_t y = 0U; y < height; ++y) {
        const uint8_t *src_row = linear + (size_t)y * width * 4U;
        for (uint32_t x = 0U; x < width; ++x) {
            size_t t_idx = compute_rgba8_2d_texel_offset(x, y, pitch, tile_mode);
            if (t_idx >= max_texels) return false;
            const uint8_t *src = src_row + (size_t)x * 4U;
            uint8_t *dst = tiled_out + t_idx * 4U;
            if (swap_rb) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = src[3];
            } else {
                memcpy(dst, src, 4U);
            }
        }
    }
    return true;
}

bool bbios_detile_lut_r32_1d_array(
    const uint8_t *tiled_lut,
    size_t         tiled_bytes,
    uint32_t       lut_width,
    uint32_t       lut_pitch,
    uint8_t       *linear_out
) {
    if (!tiled_lut || !linear_out || lut_width == 0U || lut_pitch < lut_width || (lut_pitch % 8U) != 0U) {
        return false;
    }
    size_t slice_stride = (size_t)lut_pitch * 8U * 4U;
    if (tiled_bytes < 3U * slice_stride) return false;
    for (size_t layer = 0U; layer < 3U; ++layer) {
        uint8_t *dst_layer = linear_out + layer * lut_width * 4U;
        for (uint32_t x = 0U; x < lut_width; ++x) {
            size_t texel = (size_t)(x / 8U) * 64U + (x & 1U) + ((x & 2U) << 1) + ((x & 4U) << 2);
            memcpy(dst_layer + (size_t)x * 4U, tiled_lut + layer * slice_stride + texel * 4U, 4U);
        }
    }
    return true;
}
