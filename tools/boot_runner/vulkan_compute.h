#ifndef BBIOS_VULKAN_COMPUTE_H
#define BBIOS_VULKAN_COMPUTE_H

#include <stdbool.h>
#include <stdint.h>

#include "bbios/gnm_compute_upload.h"
#include "bbios/gnm_gfx_draw.h"

bool bbios_vulkan_verify_upload(const char *spirv_path, const uint32_t constants[8],
                                const void *input, const uint32_t extent[3], bbios_upload_kind_t upload,
                                uint32_t groups, void *output_pixels);

bool bbios_vulkan_execute_buffer_fill(
    const char                        *spirv_path,
    const bbios_compute_buffer_fill_t *fill,
    void                              *output_bytes
);

bool bbios_vulkan_execute_fullscreen_draw(
    const char                        *vs_spirv_path,
    const char                        *ps_spirv_path,
    const char                        *geom_spirv_path,
    const bbios_gfx_fullscreen_draw_t *draw,
    const uint8_t                     *linear_scene_bgra,
    const uint8_t                     *linear_lut_f32,
    uint8_t                           *out_linear_rgba,
    uint32_t                          *out_nonzero_pixels
);

#endif
