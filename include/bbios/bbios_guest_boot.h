#ifndef BBIOS_GUEST_BOOT_H
#define BBIOS_GUEST_BOOT_H

#include "bbios/bbios_cpu.h"
#include "bbios/bbios_memory.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The caller initializes HLE and guest memory before preparing an entry context. */
int bbios_guest_boot_prepare(const char *eboot_path, bbios_x64_context_t *context,
                            bbios_reloc_stats_t *relocations);
int bbios_guest_compare(bbios_x64_context_t *parent, uint64_t target, uint64_t a, uint64_t b);

/* Run one guest session on a background thread. A started session owns guest
 * memory until process exit, including when guest threads stop on an error. */
int bbios_guest_boot_run(const char *documents, uint64_t direct_bytes, uint64_t flexible_bytes);
void bbios_guest_boot_log(const char *message);

#ifdef __cplusplus
}
#endif

#endif
