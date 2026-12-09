#include "bbios/bbios_memory.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <mach/mach.h>
#include <os/proc.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <unistd.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#define BBIOS_FSELF_SF_ENCRYPTED (1ULL << 1)
#define BBIOS_FSELF_SF_DEFLATED  (1ULL << 3)
#define BBIOS_FSELF_SF_BLOCKED   (1ULL << 11)
#define BBIOS_FSELF_SF_DIGESTS   (1ULL << 16)

#define BBIOS_ELF_PT_LOAD        1U
#define BBIOS_ELF_PT_TLS         7U
#define BBIOS_ELF_EM_X86_64      62U
#define BBIOS_MAX_SELF_SEGS      64U
#define BBIOS_MAX_ELF_PHDRS      64U

#pragma pack(push, 1)
typedef struct bbios_self_header {
    uint8_t  magic[4];       /* 0x4F 0x15 0x3D 0x1D */
    uint8_t  version;
    uint8_t  mode;
    uint8_t  endian;
    uint8_t  attributes;
    uint32_t key_type;
    uint16_t header_size;
    uint16_t meta_size;
    uint64_t file_size;
    uint16_t num_segments;
    uint16_t flags;
    uint32_t reserved;
} bbios_self_header_t;

typedef struct bbios_self_seg_entry {
    uint64_t flags;
    uint64_t offset;
    uint64_t compressed_size;
    uint64_t uncompressed_size;
} bbios_self_seg_entry_t;

typedef struct bbios_elf64_ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} bbios_elf64_ehdr_t;

typedef struct bbios_elf64_phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} bbios_elf64_phdr_t;
#pragma pack(pop)

typedef struct bbios_tls_alloc_meta {
    uint64_t magic;
    void    *backing_base;
    size_t   backing_size;
    uint64_t fs_base;
} bbios_tls_alloc_meta_t;

#define BBIOS_TLS_META_MAGIC 0x4242544C534D4554ULL /* "BBTLSMET" */

static uint64_t align_up_16k(uint64_t val) {
    return (val + (BBIOS_IOS_PAGE_SIZE - 1ULL)) & ~(BBIOS_IOS_PAGE_SIZE - 1ULL);
}

static uint64_t align_down_16k(uint64_t val) {
    return val & ~(BBIOS_IOS_PAGE_SIZE - 1ULL);
}

static uint64_t align_up_64(uint64_t val) {
    return (val + 63ULL) & ~63ULL;
}

static int file_seek64(FILE *fp, uint64_t offset) {
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)offset, SEEK_SET);
#else
    return fseeko(fp, (off_t)offset, SEEK_SET);
#endif
}

static struct {
    bool             initialized;
    uint8_t         *direct_base;
    uint64_t         direct_reserved;
    _Atomic uint64_t direct_committed;
    _Atomic uint64_t flexible_committed;
    uint64_t         physical_ram;
    uint64_t         jetsam_budget;
    uint64_t         recommended_direct;
    uint64_t         recommended_flex;
    bool             has_increased_limit;
    bool             is_12gb_class;
} g_mem = {0};

static void atomic_sub_saturating(_Atomic uint64_t *val, uint64_t delta) {
    uint64_t cur = atomic_load_explicit(val, memory_order_relaxed);
    while (cur >= delta &&
           !atomic_compare_exchange_weak_explicit(
               val, &cur, cur - delta, memory_order_relaxed, memory_order_relaxed)) {
    }
}

static bbios_eboot_image_info_t g_eboot = {0};
static uint64_t                 g_eboot_base_vaddr = 0;
static void                    *g_entry_stack_base = NULL;
static size_t                   g_entry_stack_size = 0;

static void probe_hardware_ram_tier(uint64_t *out_phys_ram, bool *out_is_12gb) {
    uint64_t phys = 0;
#if defined(__APPLE__)
    size_t len = sizeof(phys);
    sysctlbyname("hw.memsize", &phys, &len, NULL, 0);
#elif defined(_WIN32)
    MEMORYSTATUSEX status;
    status.dwLength = sizeof(status);
    if (GlobalMemoryStatusEx(&status)) {
        phys = status.ullTotalPhys;
    }
#else
    long pages = sysconf(_SC_PHYS_PAGES);
    long psize = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psize > 0) {
        phys = (uint64_t)pages * (uint64_t)psize;
    }
#endif
    if (out_phys_ram) *out_phys_ram = phys;
    if (out_is_12gb)  *out_is_12gb  = (phys >= BBIOS_12GB_RAM_THRESHOLD_BYTES);
}

bool bbios_memory_is_12gb_class_device(void) {
    if (g_mem.initialized) {
        return g_mem.is_12gb_class;
    }
    bool is_12gb = false;
    probe_hardware_ram_tier(NULL, &is_12gb);
    return is_12gb;
}

void *bbios_memory_get_direct_base(void) {
    return g_mem.direct_base;
}

bool bbios_mem_is_mapped(uint64_t address, size_t size) {
    if (address < 0x1000ULL || size == 0U || address > UINT64_MAX - (uint64_t)size) {
        return false;
    }
#if defined(__APPLE__) && defined(KERN_SUCCESS)
    uint8_t probe[64];
    size_t offset = 0U;
    while (offset < size) {
        size_t chunk = size - offset;
        if (chunk > sizeof(probe)) {
            chunk = sizeof(probe);
        }
        vm_size_t out_size = 0;
        kern_return_t kr = vm_read_overwrite(
            mach_task_self(),
            (vm_address_t)(address + offset),
            (vm_size_t)chunk,
            (vm_address_t)probe,
            &out_size
        );
        if (kr != KERN_SUCCESS || out_size != (vm_size_t)chunk) {
            return false;
        }
        offset += chunk;
    }
    return true;
#elif defined(_WIN32) && defined(MEM_FREE)
    uint64_t cursor = address;
    uint64_t end = address + (uint64_t)size;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cursor, &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0U) {
            return false;
        }
        uint64_t region_end = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (region_end <= cursor) {
            return false;
        }
        cursor = region_end;
    }
    return true;
#else
    if (g_mem.direct_base != NULL && g_mem.direct_reserved > 0ULL) {
        uint64_t dbase = (uint64_t)(uintptr_t)g_mem.direct_base;
        if (address >= dbase && (address - dbase) <= g_mem.direct_reserved &&
            (uint64_t)size <= g_mem.direct_reserved - (address - dbase)) {
            return true;
        }
    }
    if (g_eboot.image_base != NULL && g_eboot.image_span_bytes > 0ULL) {
        uint64_t ebase = (uint64_t)(uintptr_t)g_eboot.image_base;
        if (address >= ebase && (address - ebase) <= g_eboot.image_span_bytes &&
            (uint64_t)size <= g_eboot.image_span_bytes - (address - ebase)) {
            return true;
        }
    }
    return true;
#endif
}

#if !defined(_WIN32)
static int to_posix_prot(int prot_flags) {
    int p = PROT_NONE;
    if (prot_flags & BBIOS_PROT_READ)  p |= PROT_READ;
    if (prot_flags & BBIOS_PROT_WRITE) p |= PROT_WRITE;
    if (prot_flags & BBIOS_PROT_EXEC)  p |= PROT_EXEC;
    return p;
}
#endif

int bbios_memory_init(uint64_t requested_direct_bytes, uint64_t requested_flex_bytes) {
    if (g_mem.initialized) {
        return 0;
    }

    memset(&g_mem, 0, sizeof(g_mem));
    atomic_store_explicit(&g_mem.direct_committed, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_mem.flexible_committed, 0ULL, memory_order_relaxed);
    probe_hardware_ram_tier(&g_mem.physical_ram, &g_mem.is_12gb_class);

    /*
     * iPhone Air (A19 Pro, 12 GB LPDDR5X) Tier Selection:
     *  - 12 GB+ class: Full PS4 Pro/Orbis 5.0 GiB Direct Memory + 1.0 GiB Flexible Memory
     *  - 8 GB class:   4.5 GiB Direct target, clamped under Jetsam headroom - 512 MiB
     */
    g_mem.recommended_direct = g_mem.is_12gb_class
        ? BBIOS_DIRECT_MEM_12GB_BYTES
        : (4500ULL * 1024ULL * 1024ULL);
    g_mem.recommended_flex = g_mem.is_12gb_class
        ? BBIOS_FLEX_MEM_12GB_BYTES
        : (512ULL * 1024ULL * 1024ULL);

    uint64_t target_direct = (requested_direct_bytes > 0)
        ? requested_direct_bytes
        : g_mem.recommended_direct;
    uint64_t direct_size = align_up_16k(target_direct);
    (void)requested_flex_bytes;

#if defined(__APPLE__)
#if TARGET_OS_IPHONE
    /* os_proc_available_memory() reflects active Jetsam headroom on iOS 13+ / iOS 19+ */
    size_t avail = os_proc_available_memory();
    g_mem.jetsam_budget = (uint64_t)avail;
    g_mem.has_increased_limit = (avail >= (4ULL * 1024ULL * 1024ULL * 1024ULL));

    /*
     * On iPhone Air (12 GB RAM + increased-memory-limit), avail is ~8.5+ GB, leaving >3.5 GB
     * for 1.0 GiB Flexible Memory + Metal textures/shaders without throttling 5.0 GiB Direct!
     * On 8 GB devices (avail ~5.3 - 5.8 GB), clamp safely leaving 512 MiB headroom.
     */
    const uint64_t safety_margin = g_mem.is_12gb_class
        ? (1536ULL * 1024ULL * 1024ULL) /* 1.5 GiB reserved for 1.0 GiB Flex + Metal/HLE */
        : (512ULL * 1024ULL * 1024ULL);

    if (avail > safety_margin && direct_size > (avail - safety_margin)) {
        direct_size = align_up_16k(avail - safety_margin);
    }
#else
    g_mem.jetsam_budget = g_mem.physical_ram;
    g_mem.has_increased_limit = true;
#endif

    void *base = mmap(
        (void *)(uintptr_t)BBIOS_GUEST_BASE_HINT,
        (size_t)direct_size,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANON,
        -1,
        0
    );
    if (base == MAP_FAILED) {
        return -1;
    }
    g_mem.direct_base = (uint8_t *)base;

#elif defined(_WIN32)
    MEMORYSTATUSEX status;
    status.dwLength = sizeof(status);
    if (GlobalMemoryStatusEx(&status)) {
        g_mem.jetsam_budget = status.ullAvailPhys;
    }
    g_mem.has_increased_limit = true;
    /* GPU descriptors encode byte addresses as 32-bit values in 256-byte units. */
    const uint64_t gpu_address_limit = 1ULL << 40;
    void *base = NULL;
    if (direct_size <= gpu_address_limit) {
        for (uint64_t hint = BBIOS_GUEST_BASE_HINT; hint <= gpu_address_limit - direct_size;
             hint += BBIOS_GUEST_BASE_HINT) {
            base = VirtualAlloc((void *)(uintptr_t)hint, (SIZE_T)direct_size, MEM_RESERVE, PAGE_NOACCESS);
            if (base) break;
        }
    }
    if (!base) {
        return -1;
    }
    g_mem.direct_base = (uint8_t *)base;
#else
    g_mem.jetsam_budget = g_mem.physical_ram;
    g_mem.has_increased_limit = true;
    void *base = mmap(NULL, (size_t)direct_size, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) {
        return -1;
    }
    g_mem.direct_base = (uint8_t *)base;
#endif

    g_mem.direct_reserved = direct_size;
    g_mem.initialized = true;
    return 0;
}

void bbios_memory_shutdown(void) {
    bbios_unload_eboot_image();
    if (!g_mem.initialized || !g_mem.direct_base) {
        return;
    }
#if defined(_WIN32)
    VirtualFree(g_mem.direct_base, 0, MEM_RELEASE);
#else
    munmap(g_mem.direct_base, (size_t)g_mem.direct_reserved);
#endif
    memset(&g_mem, 0, sizeof(g_mem));
    atomic_store_explicit(&g_mem.direct_committed, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_mem.flexible_committed, 0ULL, memory_order_relaxed);
}

void *bbios_map_direct_memory(uint64_t guest_offset, size_t size, int prot_flags) {
    if (!g_mem.initialized || size == 0 ||
        (uint64_t)size > g_mem.direct_reserved ||
        guest_offset > g_mem.direct_reserved - (uint64_t)size) {
        return NULL;
    }
    uint64_t aligned_off  = align_down_16k(guest_offset);
    uint64_t end_off      = align_up_16k(guest_offset + (uint64_t)size);
    uint64_t aligned_size = end_off - aligned_off;

    if (end_off > g_mem.direct_reserved || aligned_off > g_mem.direct_reserved - aligned_size) {
        return NULL;
    }

    /* Enforce 100% Zero-JIT W^X safety on Direct Memory pools */
    int safe_prot = prot_flags & ~BBIOS_PROT_EXEC;
    if (safe_prot == BBIOS_PROT_NONE) {
        safe_prot = BBIOS_PROT_READ | BBIOS_PROT_WRITE;
    }

    uint8_t *target = g_mem.direct_base + aligned_off;
#if defined(_WIN32)
    DWORD win_prot = (safe_prot & BBIOS_PROT_WRITE) ? PAGE_READWRITE : PAGE_READONLY;
    void *res = VirtualAlloc(target, (SIZE_T)aligned_size, MEM_COMMIT, win_prot);
    if (!res) return NULL;
#else
    int flags = MAP_PRIVATE | MAP_ANON | MAP_FIXED;
    void *res = mmap(target, (size_t)aligned_size, to_posix_prot(safe_prot), flags, -1, 0);
    if (res == MAP_FAILED) {
        return NULL;
    }
#endif

    atomic_fetch_add_explicit(&g_mem.direct_committed, aligned_size, memory_order_relaxed);
    return g_mem.direct_base + guest_offset;
}

void *bbios_map_flexible_memory(void *addr_hint, size_t size, int prot_flags) {
    if (size == 0) return NULL;
    uint64_t aligned_size = align_up_16k((uint64_t)size);
#if defined(_WIN32)
    DWORD win_prot = (prot_flags & BBIOS_PROT_EXEC) ? PAGE_EXECUTE_READWRITE :
                     ((prot_flags & BBIOS_PROT_WRITE) ? PAGE_READWRITE : PAGE_READONLY);
    void *res = VirtualAlloc(addr_hint, (SIZE_T)aligned_size, MEM_RESERVE | MEM_COMMIT, win_prot);
    if (!res) return NULL;
#else
    int flags = MAP_PRIVATE | MAP_ANON;
#if defined(__APPLE__) && defined(MAP_JIT)
    if (prot_flags & BBIOS_PROT_EXEC) {
        flags |= MAP_JIT;
        addr_hint = NULL; /* Darwin kernel selects MAP_JIT region */
    }
#endif
    void *res = mmap(addr_hint, (size_t)aligned_size, to_posix_prot(prot_flags), flags, -1, 0);
    if (res == MAP_FAILED) {
        return NULL;
    }
#endif
    atomic_fetch_add_explicit(&g_mem.flexible_committed, aligned_size, memory_order_relaxed);
    return res;
}

int bbios_unmap_memory(void *addr, size_t size) {
    if (!addr || size == 0) return -1;
    uint64_t aligned_size = align_up_16k((uint64_t)size);
#if defined(_WIN32)
    return VirtualFree(addr, 0, MEM_RELEASE) ? 0 : -1;
#else
    return munmap(addr, (size_t)aligned_size);
#endif
}

void bbios_memory_get_stats(bbios_memory_stats_t *out_stats) {
    if (!out_stats) return;
    out_stats->physical_ram_bytes          = g_mem.physical_ram;
    out_stats->jetsam_safe_budget_bytes    = g_mem.jetsam_budget;
    out_stats->direct_reserved_bytes       = g_mem.direct_reserved;
    out_stats->direct_committed_bytes      = atomic_load_explicit(&g_mem.direct_committed, memory_order_relaxed);
    out_stats->flexible_committed_bytes    = atomic_load_explicit(&g_mem.flexible_committed, memory_order_relaxed);
    out_stats->has_increased_memory_limit  = g_mem.has_increased_limit;
    out_stats->is_12gb_class_device        = g_mem.is_12gb_class;
    out_stats->recommended_direct_bytes    = g_mem.recommended_direct;
    out_stats->recommended_flex_bytes      = g_mem.recommended_flex;
}

uint64_t bbios_allocate_guest_tls_block(void) {
    uint64_t tls_memsz  = (g_eboot.tls_memsz > 0) ? g_eboot.tls_memsz : BBIOS_DEFAULT_TLS_MEMSZ;
    uint64_t tls_filesz = (g_eboot.tls_filesz <= tls_memsz) ? g_eboot.tls_filesz : 0;

    /*
     * Layout inside 16 KiB-aligned RW (never EXEC) region:
     *   [0x00 .. 0x3F]                       : bbios_tls_alloc_meta_t
     *   [fs_base - tls_memsz .. fs_base - 1] : Negative Variant-II TLS (.tdata + zeroed .tbss)
     *   [fs_base + 0x00]                     : Orbis TCB self-pointer (*(uint64_t *)fs_base == fs_base)
     *   [fs_base + 0x08 .. fs_base + tls_sz] : Positive TCB / dynamic TLS slack (zeroed)
     */
    uint64_t neg_region = align_up_64(sizeof(bbios_tls_alloc_meta_t) + tls_memsz + 64ULL);
    uint64_t total_size = align_up_16k(neg_region + tls_memsz + 256ULL);

    uint8_t *raw = (uint8_t *)bbios_map_flexible_memory(
        NULL,
        (size_t)total_size,
        BBIOS_PROT_READ | BBIOS_PROT_WRITE /* Zero PROT_EXEC */
    );
    if (!raw) {
        return 0;
    }

    memset(raw, 0, (size_t)total_size);
    uint8_t *tcb_ptr = raw + neg_region;
    uint64_t fs_base = (uint64_t)(uintptr_t)tcb_ptr;

    /* Copy initial .tdata template if eboot.bin provides non-empty PT_TLS filesz */
    if (tls_filesz > 0 && g_eboot.image_base != NULL && g_eboot.tls_vaddr >= g_eboot_base_vaddr) {
        uint64_t tpl_rva = g_eboot.tls_vaddr - g_eboot_base_vaddr;
        if (tpl_rva + tls_filesz <= g_eboot.image_span_bytes) {
            memcpy(tcb_ptr - tls_memsz, g_eboot.image_base + tpl_rva, (size_t)tls_filesz);
        }
    }

    /* PS4 Orbis System V AMD64 TLS ABI invariant: fs:0x0 holds the TCB self-pointer */
    *(uint64_t *)(uintptr_t)fs_base = fs_base;

    /* Store metadata just below the negative TLS block (64-byte aligned slot at [tcb_ptr - neg_region]) */
    bbios_tls_alloc_meta_t *meta = (bbios_tls_alloc_meta_t *)(void *)raw;
    meta->magic        = BBIOS_TLS_META_MAGIC;
    meta->backing_base = raw;
    meta->backing_size = (size_t)total_size;
    meta->fs_base      = fs_base;

    /* Also store direct back-pointer at [tcb_ptr - tls_memsz - sizeof(void*)] aligned slot for O(1) free */
    void **back_slot = (void **)(void *)(tcb_ptr - align_up_64(tls_memsz) - sizeof(void *));
    *back_slot = raw;

    return fs_base;
}

void bbios_free_guest_tls_block(uint64_t fs_base) {
    if (fs_base == 0) return;
    uint64_t tls_memsz = (g_eboot.tls_memsz > 0) ? g_eboot.tls_memsz : BBIOS_DEFAULT_TLS_MEMSZ;
    uint8_t *tcb_ptr   = (uint8_t *)(uintptr_t)fs_base;
    void   **back_slot = (void **)(void *)(tcb_ptr - align_up_64(tls_memsz) - sizeof(void *));
    bbios_tls_alloc_meta_t *meta = (bbios_tls_alloc_meta_t *)(*back_slot);
    if (meta && meta->magic == BBIOS_TLS_META_MAGIC && meta->fs_base == fs_base) {
        size_t sz = meta->backing_size;
        void  *base = meta->backing_base;
        meta->magic = 0;
        bbios_unmap_memory(base, sz);
        atomic_sub_saturating(&g_mem.flexible_committed, (uint64_t)sz);
    }
}

void bbios_release_orbis_entry_stack(void) {
    if (g_entry_stack_base != NULL && g_entry_stack_size > 0) {
        bbios_unmap_memory(g_entry_stack_base, g_entry_stack_size);
        atomic_sub_saturating(&g_mem.flexible_committed, (uint64_t)g_entry_stack_size);
        g_entry_stack_base = NULL;
        g_entry_stack_size = 0;
    }
}

int bbios_prepare_orbis_entry_stack(uint64_t *out_stack_top, uint64_t *out_arg_block_rdi) {
    if (!out_stack_top || !out_arg_block_rdi) {
        return -1;
    }

    bbios_release_orbis_entry_stack();

    size_t stack_bytes = (size_t)align_up_16k(BBIOS_ORBIS_ENTRY_STACK_BYTES);
    uint8_t *stack_mem = (uint8_t *)bbios_map_flexible_memory(
        NULL,
        stack_bytes,
        BBIOS_PROT_READ | BBIOS_PROT_WRITE /* Zero PROT_EXEC */
    );
    if (!stack_mem) {
        return -1;
    }

    memset(stack_mem, 0, stack_bytes);
    g_entry_stack_base = stack_mem;
    g_entry_stack_size = stack_bytes;

    /*
     * Top 1 KiB of the 2 MiB region holds the Orbis process parameter block read by _start (0xa0):
     *   _start:
     *     mov r14d, dword ptr [rdi]   ; argc = 1
     *     lea r15, [rdi + 8]          ; argv = &argv[0]
     */
    uint8_t  *param_area = stack_mem + stack_bytes - 0x400U;
    char     *argv0_str  = (char *)(void *)(param_area + 0x100U);
    uint64_t *arg_block  = (uint64_t *)(void *)param_area;

    static const char k_orbis_argv0[] = "/app0/eboot.bin";
    memcpy(argv0_str, k_orbis_argv0, sizeof(k_orbis_argv0));

    arg_block[0] = 1ULL;                            /* argc = 1 */
    arg_block[1] = (uint64_t)(uintptr_t)argv0_str;  /* argv[0] = "/app0/eboot.bin" */
    arg_block[2] = 0ULL;                            /* argv[1] = NULL */
    arg_block[3] = 0ULL;                            /* envp[0] = NULL */
    arg_block[4] = 0ULL;                            /* auxv[0] = NULL */

    /* System V AMD64 entry RSP alignment: (RSP + 8) % 16 == 0, with sentinel return RIP 0 at [RSP] */
    uint64_t frame_16  = ((uint64_t)(uintptr_t)param_area - 64ULL) & ~15ULL;
    uint64_t stack_top = frame_16 - 8ULL;
    *(uint64_t *)(uintptr_t)stack_top = 0ULL;

    *out_stack_top     = stack_top;
    *out_arg_block_rdi = (uint64_t)(uintptr_t)arg_block;
    return 0;
}

void bbios_unload_eboot_image(void) {
    bbios_release_orbis_entry_stack();
    if (g_eboot.initial_fs_base != 0) {
        bbios_free_guest_tls_block(g_eboot.initial_fs_base);
        g_eboot.initial_fs_base = 0;
    }
    if (g_eboot.image_base != NULL && g_eboot.image_span_bytes > 0) {
        bbios_unmap_memory(g_eboot.image_base, (size_t)g_eboot.image_span_bytes);
    }
    memset(&g_eboot, 0, sizeof(g_eboot));
    g_eboot_base_vaddr = 0;
}

static bool stream_file_range(FILE *fp, uint64_t file_offset, uint8_t *dst, uint64_t byte_len) {
    if (byte_len == 0) return true;
    if (file_seek64(fp, file_offset) != 0) {
        return false;
    }
    const size_t chunk_max = 1024U * 1024U; /* 1 MiB streaming reads */
    uint64_t remaining = byte_len;
    uint8_t *cursor = dst;
    while (remaining > 0) {
        size_t to_read = (remaining > chunk_max) ? chunk_max : (size_t)remaining;
        size_t got = fread(cursor, 1, to_read, fp);
        if (got != to_read) {
            return false;
        }
        cursor    += got;
        remaining -= (uint64_t)got;
    }
    return true;
}

int bbios_load_fself_or_elf_eboot(const char *eboot_path, uint8_t **out_image_base, uint64_t *out_entry_rip) {
    if (!eboot_path || eboot_path[0] == '\0') {
        return BBIOS_LOAD_ERR_IO;
    }

    FILE *fp = fopen(eboot_path, "rb");
    if (!fp) {
        return BBIOS_LOAD_ERR_IO;
    }

    uint8_t magic[4] = {0};
    if (fread(magic, 1, 4, fp) != 4) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bool is_fself = false;
    uint64_t elf_header_offset = 0;
    uint16_t num_self_segs = 0;
    bbios_self_seg_entry_t self_segs[BBIOS_MAX_SELF_SEGS];
    memset(self_segs, 0, sizeof(self_segs));

    if (magic[0] == 0x4F && magic[1] == 0x15 && magic[2] == 0x3D && magic[3] == 0x1D) {
        is_fself = true;
        bbios_self_header_t shdr;
        if (file_seek64(fp, 0) != 0 || fread(&shdr, 1, sizeof(shdr), fp) != sizeof(shdr)) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }
        if (shdr.num_segments == 0 || shdr.num_segments > BBIOS_MAX_SELF_SEGS) {
            fclose(fp);
            return BBIOS_LOAD_ERR_ENCRYPTED_SELF;
        }
        num_self_segs = shdr.num_segments;
        if (fread(self_segs, sizeof(bbios_self_seg_entry_t), num_self_segs, fp) != num_self_segs) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }

        /* Verify segments are unencrypted FSELF (reject retail encrypted SELF; allow zlib-compressed FSELF) */
        for (uint16_t s = 0; s < num_self_segs; ++s) {
            if ((self_segs[s].flags & BBIOS_FSELF_SF_ENCRYPTED) != 0) {
                fclose(fp);
                return BBIOS_LOAD_ERR_ENCRYPTED_SELF;
            }
        }

        elf_header_offset = sizeof(bbios_self_header_t) +
                            (uint64_t)num_self_segs * sizeof(bbios_self_seg_entry_t);
    } else if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
        is_fself = false;
        elf_header_offset = 0;
    } else {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bbios_elf64_ehdr_t ehdr;
    if (file_seek64(fp, elf_header_offset) != 0 ||
        fread(&ehdr, 1, sizeof(ehdr), fp) != sizeof(ehdr)) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    if (ehdr.e_ident[0] != 0x7F || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F' ||
        ehdr.e_ident[4] != 2    || /* ELFCLASS64 */
        ehdr.e_machine  != BBIOS_ELF_EM_X86_64 ||
        ehdr.e_phentsize < sizeof(bbios_elf64_phdr_t) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum > BBIOS_MAX_ELF_PHDRS) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bbios_elf64_phdr_t phdrs[BBIOS_MAX_ELF_PHDRS];
    memset(phdrs, 0, sizeof(phdrs));
    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        uint64_t ph_off = elf_header_offset + ehdr.e_phoff + (uint64_t)i * ehdr.e_phentsize;
        if (file_seek64(fp, ph_off) != 0 ||
            fread(&phdrs[i], 1, sizeof(bbios_elf64_phdr_t), fp) != sizeof(bbios_elf64_phdr_t)) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }
    }

    /* Compute contiguous 16 KiB-aligned span across all PT_LOAD segments */
    uint64_t min_vaddr = UINT64_MAX;
    uint64_t max_vaddr = 0;
    uint32_t load_count = 0;
    uint64_t tls_vaddr = 0;
    uint64_t tls_filesz = 0;
    uint64_t tls_memsz = BBIOS_DEFAULT_TLS_MEMSZ;

    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type == BBIOS_ELF_PT_LOAD && phdrs[i].p_memsz > 0) {
            if (phdrs[i].p_filesz > phdrs[i].p_memsz) {
                fclose(fp);
                return BBIOS_LOAD_ERR_FORMAT;
            }
            uint64_t seg_lo = align_down_16k(phdrs[i].p_vaddr);
            uint64_t seg_hi = align_up_16k(phdrs[i].p_vaddr + phdrs[i].p_memsz);
            if (seg_lo < min_vaddr) min_vaddr = seg_lo;
            if (seg_hi > max_vaddr) max_vaddr = seg_hi;
            load_count++;
        } else if (phdrs[i].p_type == BBIOS_ELF_PT_TLS) {
            tls_vaddr  = phdrs[i].p_vaddr;
            tls_filesz = phdrs[i].p_filesz;
            tls_memsz  = (phdrs[i].p_memsz > 0) ? phdrs[i].p_memsz : BBIOS_DEFAULT_TLS_MEMSZ;
        }
    }

    if (load_count == 0 || max_vaddr <= min_vaddr) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bbios_unload_eboot_image();

    uint64_t total_span = align_up_16k(max_vaddr - min_vaddr);
    uint8_t *image_base = NULL;

#if defined(_WIN32)
    image_base = (uint8_t *)VirtualAlloc(NULL, (SIZE_T)total_span, MEM_RESERVE, PAGE_NOACCESS);
    if (!image_base) {
        fclose(fp);
        return BBIOS_LOAD_ERR_NOMEM;
    }
#else
    void *mapped = mmap(
        (void *)(uintptr_t)BBIOS_EBOOT_IMAGE_HINT,
        (size_t)total_span,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANON,
        -1,
        0
    );
    if (mapped == MAP_FAILED) {
        fclose(fp);
        return BBIOS_LOAD_ERR_NOMEM;
    }
    image_base = (uint8_t *)mapped;
#endif

    /* Commit each PT_LOAD strictly with READ | WRITE (zero PROT_EXEC for 100% Zero-JIT W^X) */
    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        if (phdrs[i].p_type != BBIOS_ELF_PT_LOAD || phdrs[i].p_memsz == 0) {
            continue;
        }

        uint64_t seg_rva         = phdrs[i].p_vaddr - min_vaddr;
        uint64_t aligned_rva     = align_down_16k(seg_rva);
        uint64_t aligned_end_rva = align_up_16k(seg_rva + phdrs[i].p_memsz);
        uint64_t commit_len      = aligned_end_rva - aligned_rva;

#if defined(_WIN32)
        if (!VirtualAlloc(image_base + aligned_rva, (SIZE_T)commit_len, MEM_COMMIT, PAGE_READWRITE)) {
            VirtualFree(image_base, 0, MEM_RELEASE);
            fclose(fp);
            return BBIOS_LOAD_ERR_NOMEM;
        }
#else
        if (mprotect(image_base + aligned_rva, (size_t)commit_len, PROT_READ | PROT_WRITE) != 0) {
            munmap(image_base, (size_t)total_span);
            fclose(fp);
            return BBIOS_LOAD_ERR_NOMEM;
        }
#endif

        /* Resolve payload file offset (FSELF blocked segment table vs raw ELF64 p_offset) */
        uint64_t data_file_off = phdrs[i].p_offset;
        bool     seg_deflated  = false;
        uint64_t seg_comp_sz   = phdrs[i].p_filesz;

        if (is_fself && phdrs[i].p_filesz > 0) {
            bool found_seg = false;
            for (uint16_t s = 0; s < num_self_segs; ++s) {
                uint64_t sf = self_segs[s].flags;
                uint64_t ph_index = (sf >> 20) & 0xFFFULL;
                if ((sf & BBIOS_FSELF_SF_BLOCKED) != 0 &&
                    (sf & BBIOS_FSELF_SF_DIGESTS) == 0 &&
                    ph_index == (uint64_t)i) {
                    data_file_off = self_segs[s].offset;
                    seg_comp_sz   = self_segs[s].compressed_size;
                    seg_deflated  = ((sf & BBIOS_FSELF_SF_DEFLATED) != 0 &&
                                     self_segs[s].compressed_size != self_segs[s].uncompressed_size);
                    found_seg = true;
                    break;
                }
            }
            if (!found_seg) {
                bbios_unmap_memory(image_base, (size_t)total_span);
                fclose(fp);
                return BBIOS_LOAD_ERR_FORMAT;
            }
        }

        if (phdrs[i].p_filesz > 0) {
            if (seg_deflated) {
                uint8_t *comp_buf = (uint8_t *)malloc((size_t)seg_comp_sz);
                if (!comp_buf) {
                    bbios_unmap_memory(image_base, (size_t)total_span);
                    fclose(fp);
                    return BBIOS_LOAD_ERR_NOMEM;
                }
                bool ok = stream_file_range(fp, data_file_off, comp_buf, seg_comp_sz);
                size_t unpacked = 0;
                if (ok) {
                    ok = (bbios_zlib_decompress_buffer(
                        comp_buf,
                        (size_t)seg_comp_sz,
                        image_base + seg_rva,
                        (size_t)phdrs[i].p_filesz,
                        &unpacked
                    ) == 0);
                }
                free(comp_buf);
                if (!ok) {
                    bbios_unmap_memory(image_base, (size_t)total_span);
                    fclose(fp);
                    return BBIOS_LOAD_ERR_FORMAT;
                }
            } else if (!stream_file_range(fp, data_file_off, image_base + seg_rva, phdrs[i].p_filesz)) {
                bbios_unmap_memory(image_base, (size_t)total_span);
                fclose(fp);
                return BBIOS_LOAD_ERR_IO;
            }
        }

        /* Explicitly zero BSS tail (memsz - filesz) */
        if (phdrs[i].p_memsz > phdrs[i].p_filesz) {
            memset(
                image_base + seg_rva + phdrs[i].p_filesz,
                0,
                (size_t)(phdrs[i].p_memsz - phdrs[i].p_filesz)
            );
        }
    }

    fclose(fp);

    uint64_t entry_rva = (ehdr.e_entry >= min_vaddr) ? (ehdr.e_entry - min_vaddr) : ehdr.e_entry;
    uint64_t entry_rip = (uint64_t)(uintptr_t)(image_base + entry_rva);

    g_eboot_base_vaddr           = min_vaddr;
    g_eboot.image_base           = image_base;
    g_eboot.image_span_bytes     = total_span;
    g_eboot.entry_rva            = entry_rva;
    g_eboot.entry_rip            = entry_rip;
    g_eboot.tls_vaddr            = tls_vaddr;
    g_eboot.tls_filesz           = tls_filesz;
    g_eboot.tls_memsz            = tls_memsz;
    g_eboot.load_segment_count   = load_count;
    g_eboot.is_fself             = is_fself;
    g_eboot.wx_compliant_no_exec = true;
    g_eboot.initial_fs_base      = bbios_allocate_guest_tls_block();

    if (g_eboot.initial_fs_base == 0) {
        bbios_unload_eboot_image();
        return BBIOS_LOAD_ERR_NOMEM;
    }

    if (out_image_base) *out_image_base = image_base;
    if (out_entry_rip)  *out_entry_rip  = entry_rip;
    return BBIOS_LOAD_OK;
}

uint64_t bbios_get_initial_tls_base(void) {
    return g_eboot.initial_fs_base;
}

uint64_t bbios_get_loaded_eboot_base_vaddr(void) {
    return g_eboot_base_vaddr;
}

int bbios_get_loaded_eboot_info(bbios_eboot_image_info_t *out_info) {
    if (!out_info || g_eboot.image_base == NULL) {
        return -1;
    }
    *out_info = g_eboot;
    return 0;
}
