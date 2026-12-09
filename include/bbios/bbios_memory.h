#ifndef BBIOS_MEMORY_H
#define BBIOS_MEMORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * PS4 Orbis (Bloodborne CUSA03173 v1.09) Memory, FSELF/ELF64 Loader & Dynamic Relocator
 * Target Hardware: iPhone Air (A19 Pro, 12 GB LPDDR5X RAM, iOS 19+ / deployment iOS 17+).
 *
 * Memory Tiers:
 *  - 12 GB Class Devices (iPhone Air A19 Pro / M-series iPad Pro + increased-memory-limit):
 *    ~8.5+ GB Jetsam headroom via os_proc_available_memory(), enabling unthrottled
 *    5.0 GiB Direct Memory (Onion/Garlic unified pool) + 1.0 GiB Flexible Memory.
 *  - 8 GB Class Devices:
 *    Safely clamps Direct Memory under os_proc_available_memory() - 512 MiB to prevent Jetsam kills.
 *
 * Zero-JIT W^X Guarantee:
 *  - All eboot.bin PT_LOAD segments, relocated GOT/vtable pages, and Orbis memory pools are mapped
 *    strictly PROT_READ / PROT_WRITE (NEVER PROT_EXEC) on 16 KiB (0x4000) page boundaries.
 */

#define BBIOS_IOS_PAGE_SIZE              0x4000ULL          /* 16 KiB Apple Silicon page size */
#define BBIOS_ORBIS_PAGE_SIZE            0x4000ULL          /* Orbis GPU/CPU standard 16 KiB page */
#define BBIOS_GUEST_BASE_HINT            0x0000000800000000ULL
#define BBIOS_EBOOT_IMAGE_HINT           0x0000000980000000ULL

#define BBIOS_12GB_RAM_THRESHOLD_BYTES   (11ULL * 1024ULL * 1024ULL * 1024ULL)
#define BBIOS_DIRECT_MEM_12GB_BYTES      (5ULL * 1024ULL * 1024ULL * 1024ULL)
#define BBIOS_FLEX_MEM_12GB_BYTES        (1ULL * 1024ULL * 1024ULL * 1024ULL)
#define BBIOS_DEFAULT_TLS_MEMSZ          0x750ULL
#define BBIOS_ORBIS_ENTRY_STACK_BYTES    (2ULL * 1024ULL * 1024ULL) /* 2 MiB main guest stack */

/* Loader & Relocator return status codes */
#define BBIOS_LOAD_OK                    0
#define BBIOS_LOAD_ERR_IO               (-1)
#define BBIOS_LOAD_ERR_ENCRYPTED_SELF   (-2)
#define BBIOS_LOAD_ERR_FORMAT           (-3)
#define BBIOS_LOAD_ERR_NOMEM            (-4)

typedef enum bbios_mem_prot {
    BBIOS_PROT_NONE  = 0,
    BBIOS_PROT_READ  = (1 << 0),
    BBIOS_PROT_WRITE = (1 << 1),
    BBIOS_PROT_EXEC  = (1 << 2), /* Reserved for optional CS_DEBUGGED JIT; never used for eboot/Direct/Flex */
} bbios_mem_prot_t;

typedef struct bbios_memory_stats {
    uint64_t physical_ram_bytes;
    uint64_t jetsam_safe_budget_bytes;
    uint64_t direct_reserved_bytes;
    uint64_t direct_committed_bytes;
    uint64_t flexible_committed_bytes;
    bool     has_increased_memory_limit;
    bool     is_12gb_class_device;
    uint64_t recommended_direct_bytes;
    uint64_t recommended_flex_bytes;
} bbios_memory_stats_t;

typedef struct bbios_eboot_image_info {
    uint8_t *image_base;
    uint64_t image_span_bytes;
    uint64_t entry_rip;
    uint64_t entry_rva;
    uint64_t initial_fs_base;
    uint64_t tls_vaddr;
    uint64_t tls_filesz;
    uint64_t tls_memsz;
    uint32_t load_segment_count;
    bool     is_fself;
    bool     wx_compliant_no_exec;
} bbios_eboot_image_info_t;

typedef struct bbios_reloc_stats {
    uint32_t rela_applied;
    uint32_t jmprel_bound;
    uint32_t auto_stubbed_nids;
    uint32_t data_globals_bound;
} bbios_reloc_stats_t;

int      bbios_memory_init(uint64_t requested_direct_bytes, uint64_t requested_flex_bytes);
void     bbios_memory_shutdown(void);

bool     bbios_memory_is_12gb_class_device(void);
void    *bbios_memory_get_direct_base(void);
bool     bbios_mem_is_mapped(uint64_t address, size_t size);

void    *bbios_map_direct_memory(uint64_t guest_offset, size_t size, int prot_flags);
void    *bbios_map_flexible_memory(void *addr_hint, size_t size, int prot_flags);
int      bbios_unmap_memory(void *addr, size_t size);

void     bbios_memory_get_stats(bbios_memory_stats_t *out_stats);

/*
 * Parses either an unencrypted PS4 FSELF (magic 0x4F 0x15 0x3D 0x1D, uncompressed or zlib-deflated)
 * or a raw decrypted ELF64 image, maps all PT_LOAD segments into 16 KiB-aligned W^X-safe memory
 * (PROT_READ | PROT_WRITE, zero PROT_EXEC), zeroes BSS (memsz - filesz), and allocates the initial
 * main-thread PT_TLS block (0x750 bytes + System V Orbis TCB self-pointer at fs:0x0).
 */
int      bbios_load_fself_or_elf_eboot(const char *eboot_path, uint8_t **out_image_base, uint64_t *out_entry_rip);
void     bbios_unload_eboot_image(void);
uint64_t bbios_get_initial_tls_base(void);
uint64_t bbios_get_loaded_eboot_base_vaddr(void);
int      bbios_get_loaded_eboot_info(bbios_eboot_image_info_t *out_info);

/*
 * Applies PS4 Orbis PT_DYNAMIC + PT_SCE_DYNLIBDATA relocations (DT_SCE_RELA + DT_SCE_JMPREL)
 * onto the currently loaded eboot.bin image in memory, binding all 701 imported Orbis NIDs to
 * HLE trampolines (real handlers or auto-logged stubs) and STT_OBJECT globals to guest slots.
 */
int      bbios_relocate_loaded_eboot(const char *eboot_path, bbios_reloc_stats_t *out_stats);

/*
 * Allocates a 2 MiB 16-byte-aligned W^X-safe Orbis entry stack and populates the PS4 startup
 * parameter block ([argc = 1, argv[0] = "/app0/eboot.bin", argv[1] = NULL, envp[0] = NULL])
 * so _start (0xa0) receives valid RSP and RDI registers.
 */
int      bbios_prepare_orbis_entry_stack(uint64_t *out_stack_top, uint64_t *out_arg_block_rdi);
void     bbios_release_orbis_entry_stack(void);

/*
 * Allocates/frees a per-thread Orbis PT_TLS block (16 KiB-backed, zero PROT_EXEC)
 * initialized from eboot.bin's .tdata template, zeroed .tbss (0x750 bytes), and
 * *(uint64_t *)fs_base = fs_base at fs:0x0 as required by PS4 System V AMD64 TLS.
 */
uint64_t bbios_allocate_guest_tls_block(void);
void     bbios_free_guest_tls_block(uint64_t fs_base);

/* Self-contained RFC-1950/1951 zlib/deflate uncompressor for compressed FSELF segments */
int      bbios_zlib_decompress_buffer(
    const uint8_t *src,
    size_t         src_len,
    uint8_t       *dst,
    size_t         dst_capacity,
    size_t        *out_written
);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_MEMORY_H */
