#ifndef BBIOS_BBGPU_IOS_BRIDGE_H
#define BBIOS_BBGPU_IOS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Path B (Caminho B) Bridge:
 * Connects Bloodborne-iOS (Zero-JIT ARM64 AOT + Orbis HLE + CAMetalLayer)
 * to libbbgpu_ios.a (shadPS4 video_core + GCN->SPIR-V shader_recompiler + sirit
 * + MoltenVK.xcframework).
 *
 * When compiled without BBIOS_HAS_BBGPU_MOLTENVK=1 (e.g. Codemagic CI or unit tests),
 * callers cleanly fall back to the lightweight Metal diagnostic backend.
 */

/* Stores the active CAMetalLayer* (bridged void*) before bbgpu_init() creates WindowSDL. */
void bbios_bbgpu_ios_set_metal_layer(void *ca_metal_layer_bridged,
                                     uint32_t width,
                                     uint32_t height,
                                     float contents_scale);

/* Initializes libbbgpu_ios (MoltenVK + VK_EXT_metal_surface + shadPS4 Liverpool/Presenter). */
int bbios_bbgpu_ios_init(void *ca_metal_layer_bridged,
                         const char *user_dir,
                         uint32_t width,
                         uint32_t height,
                         float contents_scale);

/* Returns true once libbbgpu_ios + MoltenVK presenter is live and accepting GNM submissions. */
bool bbios_bbgpu_ios_is_active(void);

/*
 * Resolves a GnmDriver / VideoOut NID from libbbgpu_ios (format: "NID#lib#mod" or bare 11-char NID).
 * Returns 0 if libbbgpu_ios is not linked or does not provide the symbol.
 */
uintptr_t bbios_bbgpu_ios_resolve_nid(const char *scoped_nid);

/* Submits graphics DCB/CCB buffers into shadPS4's Liverpool command processor. */
int bbios_bbgpu_ios_submit_gnm(uint32_t count,
                               const void *const *dcb_ptrs,
                               const uint32_t *dcb_sizes_bytes,
                               const void *const *ccb_ptrs,
                               const uint32_t *ccb_sizes_bytes,
                               bool has_flip,
                               uint32_t video_handle,
                               int32_t buffer_index,
                               uint32_t flip_mode,
                               int64_t flip_arg);

/* Notifies shadPS4's Liverpool compute ring doorbell (sceGnmDingDong). */
int bbios_bbgpu_ios_ding_dong(uint32_t ring_id, uint32_t next_offs_dw);

/* Shuts down libbbgpu_ios cleanly. */
void bbios_bbgpu_ios_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_BBGPU_IOS_BRIDGE_H */
