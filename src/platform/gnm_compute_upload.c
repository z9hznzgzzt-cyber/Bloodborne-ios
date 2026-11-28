#include "bbios/gnm_compute_upload.h"

#include <stdlib.h>
#include <string.h>

static bool read_shader_hash(bbios_guest_read_fn read, void *context, uint64_t address, uint32_t *hash) {
    uint32_t header[2], metadata[8];
    if (!address || !read(context, address, header, sizeof(header)) || header[0] != 0xbeeb03ffU) return false;
    const uint64_t offset = ((uint64_t)header[1] + 1U) * 8U;
    if (offset > 256 * 1024 || address > UINT64_MAX - offset - sizeof(metadata) ||
        !read(context, address + offset, metadata, sizeof(metadata))) return false;
    const uint32_t *info = metadata;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0) ++info;
    if (strncmp((const char *)info, "OrbShdr", 7) != 0 || info[5]) return false;
    *hash = info[4];
    return true;
}

bool bbios_decode_compute_upload(const bbios_pm4_dispatch_t *dispatch,
                                 const bbios_pm4_compute_state_t *registers,
                                 bbios_guest_read_fn read, void *context,
                                 bbios_compute_upload_t *upload) {
    if (!dispatch || !registers || !read || !upload || dispatch->groups[1] != 1 || dispatch->groups[2] != 1 ||
        dispatch->threads[0] != 64 || dispatch->threads[1] != 1 || dispatch->threads[2] != 1 ||
        dispatch->initiator != 1) return false;
    bbios_compute_upload_t result = {0};
    if (!read_shader_hash(read, context, dispatch->program_address, &result.shader_hash)) return false;
    const bool row = result.shader_hash == 0x306ce628U;
    const bool volume = result.shader_hash == 0x83450e2fU;
    if (!row && !volume && result.shader_hash != 0xe2c27f0cU) return false;

    const uint32_t *data = registers->registers + 0x40;
    const uint32_t *image = data + 8;
    const uint32_t format = image[1] >> 20 & 0x3fU, number = image[1] >> 26 & 0xfU;
    const uint32_t type = image[3] >> 28, tile = image[3] >> 20 & 31U, swizzle = image[3] & 0xfffU;
    const uint32_t layer = image[5] & 0x1fffU, last = image[5] >> 13 & 0x1fffU;
    const bool bgra = swizzle == 0xf2eU, cube = type == 11, clear = number == 9;
    result.width = (image[2] & 0x3fffU) + 1;
    result.height = ((image[2] >> 14) & 0x3fffU) + 1;
    result.depth = volume ? (image[4] & 0x1fffU) + 1 : 1;
    result.pitch = ((image[4] >> 13) & 0x3fffU) + 1;
    result.texel_bytes = format == 1 ? 1 : format == 11 ? 8 : format == 14 ? 16 : 4;
    result.count = data[6];
    result.groups = dispatch->groups[0];
    const uint64_t count = (uint64_t)result.width * result.height * result.depth;
    const uint64_t image_base = (((uint64_t)(image[1] & 0x3fU) << 32) | image[0]) << 8;
    if (!image_base || (image[3] >> 12 & 0xffU) || !result.count || count * result.texel_bytes > 65536 ||
        result.count > count || result.groups != (result.count + 63U) / 64U ||
        result.pitch < result.width || result.pitch % 8 ||
        (data[5] >> 16 & 0x3fffU) != result.texel_bytes) return false;

    const uint64_t table = ((uint64_t)(data[3] & 0xffffU) << 32) | data[2];
    uint32_t constants_desc[4];
    if (!table || !read(context, table, constants_desc, sizeof(constants_desc))) return false;
    const uint64_t constants = ((uint64_t)(constants_desc[1] & 0xfffU) << 32) | constants_desc[0];
    result.input_address = ((uint64_t)(data[5] & 0xfffU) << 32) | data[4];
    if (!constants || !result.input_address ||
        !read(context, constants, result.constants, sizeof(result.constants))) return false;
    result.start = result.constants[1];
    if (result.constants[0] != result.count || result.start > count || result.count > count - result.start) return false;

    if (row) {
        if (format != 4 || number != 7 || result.height != 1 || type != 12 || tile != 13 ||
            layer != last || last > (image[4] & 0x1fffU) || result.constants[4]) return false;
        result.kind = BBIOS_UPLOAD_R32_ROW;
    } else if (volume) {
        if (format != 1 || number || type != 10 || tile != 19 || result.pitch != result.width ||
            result.height % 8 || result.depth % 4 || result.count != count || result.start ||
            result.constants[2] != result.width || result.constants[3] != result.width * result.height ||
            result.constants[4] || result.constants[5] || result.constants[6]) return false;
        result.kind = BBIOS_UPLOAD_R8_VOLUME;
    } else {
        if ((type != 9 && !cube) || tile != 13 || (!cube && layer) || (cube && layer != last) ||
            result.constants[2] != result.width || result.constants[4] || result.constants[5]) return false;
        if (format == 10 && (bgra || swizzle == 0xfacU) && (!number || (clear && bgra && !cube))) {
            if (cube && !bgra) return false;
            result.kind = clear ? BBIOS_UPLOAD_RGBA8_CLEAR : cube ? BBIOS_UPLOAD_RGBA8_ARRAY : BBIOS_UPLOAD_RGBA8;
            result.variant = clear ? 1 : cube ? 2 : bgra ? 0 : 3;
        } else if (!cube && format == 11 && number == 7 && swizzle == 0x22cU) {
            result.kind = BBIOS_UPLOAD_RG32;
            result.variant = 4;
        } else if (!cube && format == 1 && !number && swizzle == 0x800U) {
            result.kind = BBIOS_UPLOAD_R8;
            result.variant = 5;
        } else if (!cube && format == 14 && number == 7 && swizzle == 0xfacU) {
            result.kind = BBIOS_UPLOAD_RGBA32;
            result.variant = 6;
        } else {
            return false;
        }
    }
    const uint32_t slice = volume ? 0 : layer;
    result.image_address = image_base + (uint64_t)slice * result.pitch *
        ((result.height + 7U) & ~7U) * result.texel_bytes;
    *upload = result;
    return true;
}

static size_t thin_offset(size_t x, size_t y, size_t pitch) {
    return (y / 8 * (pitch / 8) + x / 8) * 64U + (x & 1U) + ((y & 1U) << 1) +
        ((x & 2U) << 1) + ((y & 2U) << 2) + ((x & 4U) << 2) + ((y & 4U) << 3);
}

static size_t volume_offset(size_t x, size_t y, size_t z, size_t width, size_t height) {
    const size_t block = ((z / 4U * (height / 8U) + y / 8U) * (width / 8U) + x / 8U) * 256U;
    return block + ((x & 1U) | ((y & 1U) << 1) | ((x & 2U) << 1) | ((y & 2U) << 2) |
        ((z & 3U) << 4) | ((x & 4U) << 4) | ((y & 4U) << 5));
}

bool bbios_commit_compute_upload(const bbios_compute_upload_t *upload, const void *linear,
                                 bbios_guest_read_fn read, bbios_guest_write_fn write, void *context) {
    if (!upload || !linear || !read || !write || !upload->width || !upload->height || !upload->depth ||
        !upload->texel_bytes || !upload->count || upload->pitch < upload->width || !upload->image_address ||
        upload->pitch > 16384 || upload->height > 16384 || upload->depth > 8192 ||
        upload->width > 16384 || upload->texel_bytes > 16) return false;
    const bool volume = upload->kind == BBIOS_UPLOAD_R8_VOLUME;
    const size_t plane = (size_t)upload->width * upload->height;
    const size_t count = plane * upload->depth;
    if (upload->start > count || upload->count > count - upload->start || upload->pitch % 8 ||
        (volume && (upload->pitch != upload->width || upload->height % 8 || upload->depth % 4)) ||
        (!volume && upload->depth != 1)) return false;
    const size_t texels = volume ? count : thin_offset(upload->width - 1, upload->height - 1, upload->pitch) + 1;
    const size_t length = texels * upload->texel_bytes;
    if (length > 16U * 1024U * 1024U) return false;
    uint8_t *tiled = malloc(length);
    if (!tiled) return false;
    bool ok = read(context, upload->image_address, tiled, length);
    if (ok) {
        for (size_t i = 0; i < upload->count; ++i) {
            const size_t pixel = upload->start + i;
            const size_t x = pixel % upload->width, y = pixel / upload->width % upload->height;
            const size_t offset = volume ? volume_offset(x, y, pixel / plane, upload->width, upload->height) :
                thin_offset(x, y, upload->pitch);
            memcpy(tiled + offset * upload->texel_bytes, (const uint8_t *)linear + i * upload->texel_bytes,
                   upload->texel_bytes);
        }
        ok = write(context, upload->image_address, tiled, length);
    }
    free(tiled);
    return ok;
}

bool bbios_decode_compute_buffer_fill(
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *registers,
    bbios_guest_read_fn              read,
    void                            *context,
    bbios_compute_buffer_fill_t     *out_fill
) {
    if (!dispatch || !registers || !read || !out_fill ||
        dispatch->groups[0] == 0U || dispatch->groups[1] != 1U || dispatch->groups[2] != 1U ||
        dispatch->threads[0] != 64U || dispatch->threads[1] != 1U || dispatch->threads[2] != 1U ||
        (dispatch->initiator & 1U) == 0U) {
        return false;
    }
    uint32_t shader_hash = 0U;
    if (!read_shader_hash(read, context, dispatch->program_address, &shader_hash)) {
        return false;
    }
    if (shader_hash != 0x8B355B5AU && shader_hash != 0xA224D59EU) {
        return false;
    }

    const uint32_t *ud = registers->registers + 0x40U;
    /* ud[4..7] = destination V# buffer, ud[8..11] = 16-byte source clear color V# buffer */
    uint64_t dst_addr   = (((uint64_t)(ud[5] & 0xFFFU)) << 32) | ud[4];
    uint32_t dst_stride = (ud[5] >> 16) & 0x3FFFU;
    uint32_t dst_count  = ud[6];

    uint64_t src_addr   = (((uint64_t)(ud[9] & 0xFFFU)) << 32) | ud[8];
    uint32_t src_stride = (ud[9] >> 16) & 0x3FFFU;
    uint32_t src_count  = ud[10];

    if (!dst_addr || !src_addr || src_stride != 16U || src_count == 0U) {
        return false;
    }

    size_t expected_bytes = 0U;
    if (shader_hash == 0x8B355B5AU) {
        /* Writes 128 uint32_t elements per 64-thread workgroup */
        if (dst_stride != 4U || dst_count != dispatch->groups[0] * 128U) return false;
        expected_bytes = (size_t)dst_count * 4U;
    } else {
        /* 0xA224D59E: writes 64 vec4 (16-byte) elements per 64-thread workgroup */
        if (dst_stride != 16U || dst_count != dispatch->groups[0] * 64U) return false;
        expected_bytes = (size_t)dst_count * 16U;
    }
    if (expected_bytes == 0U || expected_bytes > 32U * 1024U * 1024U) {
        return false;
    }

    uint32_t clear_words[4] = {0};
    if (!read(context, src_addr, clear_words, sizeof(clear_words))) {
        return false;
    }

    out_fill->shader_hash = shader_hash;
    out_fill->groups      = dispatch->groups[0];
    out_fill->src_address = src_addr;
    out_fill->dst_address = dst_addr;
    out_fill->dst_bytes   = expected_bytes;
    memcpy(out_fill->clear_words, clear_words, sizeof(clear_words));
    return true;
}

static bool decode_vsharp_buffer(const uint32_t *v, uint64_t *out_addr, uint32_t *out_stride, uint32_t *out_count) {
    uint64_t addr = (((uint64_t)(v[1] & 0xFFFU)) << 32) | v[0];
    uint32_t stride = (v[1] >> 16) & 0x3FFFU;
    uint32_t count = v[2];
    if (!addr || !count) return false;
    if (stride == 0U) stride = 4U;
    *out_addr = addr;
    *out_stride = stride;
    *out_count = count;
    return true;
}

bool bbios_decode_compute_scatter_copy(
    const bbios_pm4_dispatch_t      *dispatch,
    const bbios_pm4_compute_state_t *registers,
    bbios_guest_read_fn              read,
    void                            *context,
    bbios_compute_scatter_copy_t    *out_copy
) {
    if (!dispatch || !registers || !read || !out_copy ||
        dispatch->groups[0] == 0U || dispatch->groups[1] != 1U || dispatch->groups[2] != 1U ||
        dispatch->threads[0] != 64U || dispatch->threads[1] != 1U || dispatch->threads[2] != 1U ||
        (dispatch->initiator & 1U) == 0U) {
        return false;
    }
    uint32_t shader_hash = 0U;
    if (!read_shader_hash(read, context, dispatch->program_address, &shader_hash) ||
        shader_hash != 0xFEFEBF9FU) {
        return false;
    }

    const uint32_t *ud = registers->registers + 0x40U;
    const size_t min_cmd_bytes = (size_t)dispatch->groups[0] * 12U;
    static const unsigned bases[3] = {1U, 2U, 4U};
    for (unsigned b = 0U; b < 3U; ++b) {
        const unsigned base = bases[b];
        uint64_t a1 = 0, a2 = 0, a3 = 0;
        uint32_t s1 = 0, s2 = 0, s3 = 0;
        uint32_t c1 = 0, c2 = 0, c3 = 0;
        if (!decode_vsharp_buffer(ud + base, &a1, &s1, &c1) ||
            !decode_vsharp_buffer(ud + base + 4U, &a2, &s2, &c2) ||
            !decode_vsharp_buffer(ud + base + 8U, &a3, &s3, &c3)) {
            continue;
        }
        size_t b1 = (size_t)c1 * s1;
        size_t b2 = (size_t)c2 * s2;
        size_t b3 = (size_t)c3 * s3;
        if (b1 < min_cmd_bytes || b1 > 32U * 1024U * 1024U ||
            b2 == 0U || b2 > 32U * 1024U * 1024U ||
            b3 == 0U || b3 > 32U * 1024U * 1024U) {
            continue;
        }
        uint32_t probe[3] = {0};
        if (!read(context, a1, probe, sizeof(probe)) ||
            !read(context, a2, probe, 4U) ||
            !read(context, a3, probe, 4U)) {
            continue;
        }
        out_copy->shader_hash      = shader_hash;
        out_copy->groups           = dispatch->groups[0];
        out_copy->dst_limit_dwords = ud[0];
        out_copy->cmd_address      = a1;
        out_copy->cmd_bytes        = b1;
        out_copy->src_address      = a2;
        out_copy->src_bytes        = b2;
        out_copy->dst_address      = a3;
        out_copy->dst_bytes        = b3;
        return true;
    }
    return false;
}
