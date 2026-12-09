#include "orbis_hle_internal.h"

#include <math.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * Orbis libc.prx & Itanium C++ ABI Runtime Layer (src/hle/orbis_libc.c)
 *
 * Provides native ARM64 C17 implementations for Bloodborne v1.09's C/C++ runtime:
 *  - Startup & Itanium C++ ABI (_init_env, __cxa_atexit, __cxa_guard_*, __cxa_pure_virtual)
 *  - 16-byte aligned Guest Heap & C++ new/delete + sceLibcMspace*
 *  - LP64 String, Wide-String (UTF-16 Orbis wchar_t), Numeric, Format & Virtualized FILE* I/O
 *  - C11 / Dinkumware Mutex, Condition Variable & Thread-Specific Storage (mtx_*, cnd_*, tss_*)
 *  - System V AMD64 XMM0/XMM1 IEEE-754 Math Primitives
 */

#define BBIOS_MAX_ATEXIT_HANDLERS  8192U
#define BBIOS_MAX_LIBC_FILES       256U
#define BBIOS_LIBC_FILE_HANDLE_TAG 0x424246494C450000ULL /* "BBFILE\0\0" */
#define BBIOS_HEAP_BLOCK_MAGIC     0x4242484541504D47ULL /* "BBHEAPMG" */
#define BBIOS_MAX_TSS_KEYS         128U

typedef struct bbios_atexit_entry {
    uint64_t func_rip;
    uint64_t arg;
    uint64_t dso_handle;
} bbios_atexit_entry_t;

typedef struct bbios_heap_hdr {
    uint64_t magic;
    void    *raw_alloc;
    size_t   user_size;
    size_t   alignment;
} bbios_heap_hdr_t;

typedef struct bbios_libc_file {
    uint64_t tag_magic;
    bool     in_use;
    FILE    *host_fp;
} bbios_libc_file_t;

typedef struct bbios_tss_slot {
    bool     in_use;
    uint64_t dtor_rip;
} bbios_tss_slot_t;

static bbios_atexit_entry_t    g_atexit_table[BBIOS_MAX_ATEXIT_HANDLERS];
static size_t                  g_atexit_count = 0;
static bbios_libc_file_t       g_libc_files[BBIOS_MAX_LIBC_FILES];
static bbios_tss_slot_t        g_tss_slots[BBIOS_MAX_TSS_KEYS];
static _Thread_local uint64_t  t_tss_values[BBIOS_MAX_TSS_KEYS];
static atomic_flag             g_cxa_guard_lock = ATOMIC_FLAG_INIT;
static uint32_t                g_rand_state   = 1U;
static char                   *g_strtok_save  = NULL;

void bbios_libc_reset(void) {
    g_atexit_count = 0;
    memset(g_atexit_table, 0, sizeof(g_atexit_table));
    for (size_t i = 0; i < BBIOS_MAX_LIBC_FILES; ++i) {
        if (g_libc_files[i].in_use && g_libc_files[i].host_fp) {
            fclose(g_libc_files[i].host_fp);
        }
        g_libc_files[i].host_fp   = NULL;
        g_libc_files[i].in_use    = false;
        g_libc_files[i].tag_magic = 0;
    }
    memset(g_tss_slots, 0, sizeof(g_tss_slots));
    memset(t_tss_values, 0, sizeof(t_tss_values));
    atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
    g_rand_state  = 1U;
    g_strtok_save = NULL;
}

/* =========================================================================
 * 1. Lifecycle, Startup & Itanium C++ ABI
 * ========================================================================= */

static uint64_t hle_libc_init_env(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8,  uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL;
}

static uint64_t hle_libc_cxa_atexit(
    uint64_t func_rip, uint64_t arg, uint64_t dso_handle,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (func_rip == 0) {
        return 0ULL;
    }
    if (g_atexit_count < BBIOS_MAX_ATEXIT_HANDLERS) {
        g_atexit_table[g_atexit_count].func_rip   = func_rip;
        g_atexit_table[g_atexit_count].arg        = arg;
        g_atexit_table[g_atexit_count].dso_handle = dso_handle;
        g_atexit_count++;
    }
    return 0ULL;
}

static uint64_t hle_libc_atexit(
    uint64_t func_rip, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx;
    return hle_libc_cxa_atexit(func_rip, 0ULL, 0ULL, rcx, r8, r9, ctx);
}

static uint64_t hle_libc_cxa_finalize(
    uint64_t dso_handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)dso_handle; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL;
}

static uint64_t hle_libc_cxa_guard_acquire(
    uint64_t guard_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (guard_ptr == 0) return 0ULL;
    uint8_t *g = (uint8_t *)(uintptr_t)guard_ptr;
    for (;;) {
        while (atomic_flag_test_and_set_explicit(&g_cxa_guard_lock, memory_order_acquire)) {}
        if (g[0] != 0U) {
            atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
            return 0ULL;
        }
        if (g[1] == 0U) {
            g[1] = 1U;
            atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
            return 1ULL;
        }
        atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
    }
}

static uint64_t hle_libc_cxa_guard_release(
    uint64_t guard_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (guard_ptr != 0) {
        uint8_t *g = (uint8_t *)(uintptr_t)guard_ptr;
        while (atomic_flag_test_and_set_explicit(&g_cxa_guard_lock, memory_order_acquire)) {}
        g[0] = 1U;
        g[1] = 0U;
        atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
    }
    return 0ULL;
}

static uint64_t hle_libc_cxa_guard_abort(
    uint64_t guard_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (guard_ptr != 0) {
        uint8_t *g = (uint8_t *)(uintptr_t)guard_ptr;
        while (atomic_flag_test_and_set_explicit(&g_cxa_guard_lock, memory_order_acquire)) {}
        g[0] = 0U;
        g[1] = 0U;
        atomic_flag_clear_explicit(&g_cxa_guard_lock, memory_order_release);
    }
    return 0ULL;
}

static uint64_t hle_libc_halt_guest(
    uint64_t status_code, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        ctx->rip = 0ULL; /* Cleanly exits guest execution loop without killing host process */
    }
    return status_code;
}

/* =========================================================================
 * 2. 16-Byte Aligned Guest Heap, C++ new/delete & sceLibcMspace*
 * ========================================================================= */

static void *guest_aligned_alloc_impl(size_t size, size_t alignment, bool zero_fill) {
    if (size == 0) size = 16U;
    if (alignment < 16U) alignment = 16U;
    if (alignment > (SIZE_MAX >> 1U)) return NULL;
    if ((alignment & (alignment - 1U)) != 0U) {
        size_t p2 = 16U;
        while (p2 < alignment) p2 <<= 1;
        alignment = p2;
    }
    if (size > SIZE_MAX - sizeof(bbios_heap_hdr_t) - alignment) {
        return NULL;
    }

    size_t total = sizeof(bbios_heap_hdr_t) + alignment + size;
    uint8_t *raw = (uint8_t *)malloc(total);
    if (!raw) return NULL;
    if (zero_fill) {
        memset(raw, 0, total);
    }

    uintptr_t start_addr = (uintptr_t)(raw + sizeof(bbios_heap_hdr_t));
    uintptr_t aligned_u  = (start_addr + (alignment - 1U)) & ~(uintptr_t)(alignment - 1U);
    bbios_heap_hdr_t *hdr = ((bbios_heap_hdr_t *)(void *)aligned_u) - 1;
    hdr->magic     = BBIOS_HEAP_BLOCK_MAGIC;
    hdr->raw_alloc = raw;
    hdr->user_size = size;
    hdr->alignment = alignment;
    return (void *)aligned_u;
}

static void guest_aligned_free_impl(void *user_ptr) {
    if (!user_ptr) return;
    if (((uintptr_t)user_ptr & 0x7U) != 0U) return;
    bbios_heap_hdr_t *hdr = ((bbios_heap_hdr_t *)user_ptr) - 1;
    if (hdr->magic == BBIOS_HEAP_BLOCK_MAGIC && hdr->raw_alloc != NULL) {
        void *raw = hdr->raw_alloc;
        hdr->magic     = 0;
        hdr->raw_alloc = NULL;
        free(raw);
    }
}

static void *guest_aligned_realloc_impl(void *old_ptr, size_t new_size) {
    if (!old_ptr) {
        return guest_aligned_alloc_impl(new_size, 16U, false);
    }
    if (new_size == 0) {
        guest_aligned_free_impl(old_ptr);
        return NULL;
    }
    bbios_heap_hdr_t *hdr = ((bbios_heap_hdr_t *)old_ptr) - 1;
    if (hdr->magic != BBIOS_HEAP_BLOCK_MAGIC) {
        return guest_aligned_alloc_impl(new_size, 16U, false);
    }
    if (new_size <= hdr->user_size) {
        return old_ptr;
    }
    void *fresh = guest_aligned_alloc_impl(new_size, hdr->alignment, false);
    if (!fresh) return NULL;
    memcpy(fresh, old_ptr, hdr->user_size);
    guest_aligned_free_impl(old_ptr);
    return fresh;
}

static uint64_t hle_libc_malloc(
    uint64_t sz, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)guest_aligned_alloc_impl((size_t)sz, 16U, false);
}

static uint64_t hle_libc_calloc(
    uint64_t nmemb, uint64_t sz, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    size_t count = (size_t)nmemb;
    size_t elem  = (size_t)sz;
    if (count != 0U && elem > SIZE_MAX / count) {
        return 0ULL;
    }
    size_t total = count * elem;
    return (uint64_t)(uintptr_t)guest_aligned_alloc_impl(total, 16U, true);
}

static uint64_t hle_libc_realloc(
    uint64_t ptr, uint64_t sz, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)guest_aligned_realloc_impl((void *)(uintptr_t)ptr, (size_t)sz);
}

static uint64_t hle_libc_free(
    uint64_t ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    guest_aligned_free_impl((void *)(uintptr_t)ptr);
    return 0ULL;
}

static uint64_t hle_libc_memalign(
    uint64_t alignment, uint64_t sz, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)guest_aligned_alloc_impl((size_t)sz, (size_t)alignment, false);
}

static uint64_t hle_libc_posix_memalign(
    uint64_t memptr, uint64_t alignment, uint64_t sz,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (memptr == 0 || alignment < sizeof(void *) || (alignment & (alignment - 1ULL)) != 0ULL) {
        return 22ULL; /* EINVAL */
    }
    void *p = guest_aligned_alloc_impl((size_t)sz, (size_t)alignment, false);
    if (!p) return 12ULL; /* ENOMEM */
    *(uint64_t *)(uintptr_t)memptr = (uint64_t)(uintptr_t)p;
    return 0ULL;
}

static uint64_t hle_mspace_create(
    uint64_t name_ptr, uint64_t base, uint64_t cap,
    uint64_t flag, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)name_ptr; (void)cap; (void)flag; (void)r8; (void)r9; (void)ctx;
    return (base != 0) ? base : 0x60000001ULL;
}

static uint64_t hle_mspace_destroy(
    uint64_t msp, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL;
}

static uint64_t hle_mspace_malloc(
    uint64_t msp, uint64_t sz, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_malloc(sz, 0, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_mspace_free(
    uint64_t msp, uint64_t ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_free(ptr, 0, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_mspace_calloc(
    uint64_t msp, uint64_t nelem, uint64_t sz,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_calloc(nelem, sz, 0, rcx, r8, r9, ctx);
}

static uint64_t hle_mspace_realloc(
    uint64_t msp, uint64_t ptr, uint64_t sz,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_realloc(ptr, sz, 0, rcx, r8, r9, ctx);
}

static uint64_t hle_mspace_memalign(
    uint64_t msp, uint64_t boundary, uint64_t sz,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_memalign(boundary, sz, 0, rcx, r8, r9, ctx);
}

static uint64_t hle_mspace_posix_memalign(
    uint64_t msp, uint64_t out_ptr, uint64_t boundary,
    uint64_t sz, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)msp;
    return hle_libc_posix_memalign(out_ptr, boundary, sz, 0, r8, r9, ctx);
}

/* =========================================================================
 * 3. Memory, Narrow String & PS4 Orbis UTF-16 Wide String Primitives
 * ========================================================================= */

static uint64_t hle_libc_memcpy(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0 && n > 0) {
        memcpy((void *)(uintptr_t)dst, (const void *)(uintptr_t)src, (size_t)n);
    }
    return dst;
}

static uint64_t hle_libc_memmove(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0 && n > 0) {
        const uint8_t *s = (const uint8_t *)(uintptr_t)src;
        uint8_t       *d = (uint8_t *)(uintptr_t)dst;
        if (d < s || d >= s + n) {
            memcpy(d, s, (size_t)n);
        } else if (d > s) {
            for (size_t i = (size_t)n; i > 0; --i) {
                d[i - 1] = s[i - 1];
            }
        }
    }
    return dst;
}

static uint64_t hle_libc_memset(
    uint64_t dst, uint64_t c, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && n > 0) {
        memset((void *)(uintptr_t)dst, (int)(c & 0xFFU), (size_t)n);
    }
    return dst;
}

static uint64_t hle_libc_memcmp(
    uint64_t s1, uint64_t s2, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (n == 0 || s1 == s2) return 0ULL;
    const uint8_t *a = (const uint8_t *)(uintptr_t)s1;
    const uint8_t *b = (const uint8_t *)(uintptr_t)s2;
    for (size_t i = 0; i < (size_t)n; ++i) {
        if (a[i] != b[i]) {
            return (uint64_t)(int64_t)((int)a[i] - (int)b[i]);
        }
    }
    return 0ULL;
}

static uint64_t hle_libc_memchr(
    uint64_t s_ptr, uint64_t c, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0) return 0ULL;
    const uint8_t *p = (const uint8_t *)(uintptr_t)s_ptr;
    uint8_t target = (uint8_t)(c & 0xFFU);
    for (size_t i = 0; i < (size_t)n; ++i) {
        if (p[i] == target) return (uint64_t)(uintptr_t)(p + i);
    }
    return 0ULL;
}

static uint64_t hle_libc_strlen(
    uint64_t s_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return s_ptr ? (uint64_t)strlen((const char *)(uintptr_t)s_ptr) : 0ULL;
}

static uint64_t hle_libc_strcpy(
    uint64_t dst, uint64_t src, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0) {
        size_t len = strlen((const char *)(uintptr_t)src) + 1U;
        memcpy((void *)(uintptr_t)dst, (const void *)(uintptr_t)src, len);
    }
    return dst;
}

static uint64_t hle_libc_strncpy(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0 && n > 0) {
        char       *d = (char *)(uintptr_t)dst;
        const char *s = (const char *)(uintptr_t)src;
        size_t i = 0;
        for (; i < (size_t)n && s[i] != '\0'; ++i) d[i] = s[i];
        for (; i < (size_t)n; ++i) d[i] = '\0';
    }
    return dst;
}

static uint64_t hle_libc_strcat(
    uint64_t dst, uint64_t src, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0) {
        char       *d = (char *)(uintptr_t)dst;
        const char *s = (const char *)(uintptr_t)src;
        size_t dlen = strlen(d);
        size_t slen = strlen(s);
        memcpy(d + dlen, s, slen + 1U);
    }
    return dst;
}

static uint64_t hle_libc_strncat(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0) {
        char       *d = (char *)(uintptr_t)dst;
        const char *s = (const char *)(uintptr_t)src;
        size_t dlen = strlen(d);
        size_t i = 0;
        for (; i < (size_t)n && s[i] != '\0'; ++i) d[dlen + i] = s[i];
        d[dlen + i] = '\0';
    }
    return dst;
}

static uint64_t hle_libc_strcmp(
    uint64_t s1, uint64_t s2, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s1 == s2) return 0ULL;
    if (s1 == 0)  return (uint64_t)(int64_t)(-1LL);
    if (s2 == 0)  return 1ULL;
    return (uint64_t)(int64_t)strcmp((const char *)(uintptr_t)s1, (const char *)(uintptr_t)s2);
}

static uint64_t hle_libc_strncmp(
    uint64_t s1, uint64_t s2, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (n == 0 || s1 == s2) return 0ULL;
    if (s1 == 0) return (uint64_t)(int64_t)(-1LL);
    if (s2 == 0) return 1ULL;
    return (uint64_t)(int64_t)strncmp((const char *)(uintptr_t)s1, (const char *)(uintptr_t)s2, (size_t)n);
}

static unsigned char ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static uint64_t hle_libc_strcasecmp(
    uint64_t s1, uint64_t s2, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s1 == s2) return 0ULL;
    const unsigned char *a = (const unsigned char *)(uintptr_t)s1;
    const unsigned char *b = (const unsigned char *)(uintptr_t)s2;
    while (*a && ascii_lower(*a) == ascii_lower(*b)) {
        a++;
        b++;
    }
    return (uint64_t)(int64_t)((int)ascii_lower(*a) - (int)ascii_lower(*b));
}

static uint64_t hle_libc_strncasecmp(
    uint64_t s1, uint64_t s2, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (n == 0 || s1 == s2) return 0ULL;
    const unsigned char *a = (const unsigned char *)(uintptr_t)s1;
    const unsigned char *b = (const unsigned char *)(uintptr_t)s2;
    for (size_t i = 0; i < (size_t)n; ++i) {
        int diff = (int)ascii_lower(a[i]) - (int)ascii_lower(b[i]);
        if (diff != 0 || a[i] == '\0') return (uint64_t)(int64_t)diff;
    }
    return 0ULL;
}

static uint64_t hle_libc_strchr(
    uint64_t s_ptr, uint64_t c, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0) return 0ULL;
    const char *p = (const char *)(uintptr_t)s_ptr;
    char ch = (char)(c & 0xFFU);
    for (;; ++p) {
        if (*p == ch) return (uint64_t)(uintptr_t)p;
        if (*p == '\0') return 0ULL;
    }
}

static uint64_t hle_libc_strrchr(
    uint64_t s_ptr, uint64_t c, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0) return 0ULL;
    const char *p    = (const char *)(uintptr_t)s_ptr;
    const char *last = NULL;
    char ch = (char)(c & 0xFFU);
    for (;; ++p) {
        if (*p == ch) last = p;
        if (*p == '\0') break;
    }
    return (uint64_t)(uintptr_t)last;
}

static uint64_t hle_libc_strstr(
    uint64_t hay_ptr, uint64_t needle_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (hay_ptr == 0 || needle_ptr == 0) return 0ULL;
    const char *h = (const char *)(uintptr_t)hay_ptr;
    const char *n = (const char *)(uintptr_t)needle_ptr;
    if (*n == '\0') return hay_ptr;
    size_t nlen = strlen(n);
    for (; *h != '\0'; ++h) {
        if (*h == *n && strncmp(h, n, nlen) == 0) {
            return (uint64_t)(uintptr_t)h;
        }
    }
    return 0ULL;
}

static bool char_in_set(char c, const char *set) {
    for (; *set != '\0'; ++set) {
        if (*set == c) return true;
    }
    return false;
}

static uint64_t hle_libc_strpbrk(
    uint64_t s_ptr, uint64_t acc_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0 || acc_ptr == 0) return 0ULL;
    const char *s   = (const char *)(uintptr_t)s_ptr;
    const char *acc = (const char *)(uintptr_t)acc_ptr;
    for (; *s != '\0'; ++s) {
        if (char_in_set(*s, acc)) return (uint64_t)(uintptr_t)s;
    }
    return 0ULL;
}

static uint64_t hle_libc_strspn(
    uint64_t s_ptr, uint64_t acc_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0 || acc_ptr == 0) return 0ULL;
    const char *s   = (const char *)(uintptr_t)s_ptr;
    const char *acc = (const char *)(uintptr_t)acc_ptr;
    size_t n = 0;
    while (s[n] != '\0' && char_in_set(s[n], acc)) n++;
    return (uint64_t)n;
}

static uint64_t hle_libc_strcspn(
    uint64_t s_ptr, uint64_t rej_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s_ptr == 0 || rej_ptr == 0) return 0ULL;
    const char *s   = (const char *)(uintptr_t)s_ptr;
    const char *rej = (const char *)(uintptr_t)rej_ptr;
    size_t n = 0;
    while (s[n] != '\0' && !char_in_set(s[n], rej)) n++;
    return (uint64_t)n;
}

static uint64_t hle_libc_strtok(
    uint64_t str_ptr, uint64_t delim_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (delim_ptr == 0) return 0ULL;
    const char *delim = (const char *)(uintptr_t)delim_ptr;
    char *s = (str_ptr != 0) ? (char *)(uintptr_t)str_ptr : g_strtok_save;
    if (!s) return 0ULL;
    while (*s != '\0' && char_in_set(*s, delim)) s++;
    if (*s == '\0') {
        g_strtok_save = NULL;
        return 0ULL;
    }
    char *tok = s;
    while (*s != '\0' && !char_in_set(*s, delim)) s++;
    if (*s != '\0') {
        *s = '\0';
        g_strtok_save = s + 1;
    } else {
        g_strtok_save = NULL;
    }
    return (uint64_t)(uintptr_t)tok;
}

/* PS4 Orbis SDK compiles with -fshort-wchar (sizeof(wchar_t) == 2 bytes) */
static uint64_t hle_libc_wcslen(
    uint64_t ws_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ws_ptr == 0) return 0ULL;
    const uint16_t *w = (const uint16_t *)(uintptr_t)ws_ptr;
    size_t n = 0;
    while (w[n] != 0U) n++;
    return (uint64_t)n;
}

static uint64_t hle_libc_wcscpy(
    uint64_t dst, uint64_t src, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0) {
        uint16_t       *d = (uint16_t *)(uintptr_t)dst;
        const uint16_t *s = (const uint16_t *)(uintptr_t)src;
        while ((*d++ = *s++) != 0U) {}
    }
    return dst;
}

static uint64_t hle_libc_wcsncpy(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && src != 0 && n > 0) {
        uint16_t       *d = (uint16_t *)(uintptr_t)dst;
        const uint16_t *s = (const uint16_t *)(uintptr_t)src;
        size_t i = 0;
        for (; i < (size_t)n && s[i] != 0U; ++i) d[i] = s[i];
        for (; i < (size_t)n; ++i) d[i] = 0U;
    }
    return dst;
}

static uint64_t hle_libc_wcscmp(
    uint64_t s1, uint64_t s2, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (s1 == s2) return 0ULL;
    const uint16_t *a = (const uint16_t *)(uintptr_t)s1;
    const uint16_t *b = (const uint16_t *)(uintptr_t)s2;
    while (*a != 0U && *a == *b) { a++; b++; }
    return (uint64_t)(int64_t)((int)*a - (int)*b);
}

static uint64_t hle_libc_wcsncmp(
    uint64_t s1, uint64_t s2, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (n == 0 || s1 == s2) return 0ULL;
    const uint16_t *a = (const uint16_t *)(uintptr_t)s1;
    const uint16_t *b = (const uint16_t *)(uintptr_t)s2;
    for (size_t i = 0; i < (size_t)n; ++i) {
        if (a[i] != b[i] || a[i] == 0U) {
            return (uint64_t)(int64_t)((int)a[i] - (int)b[i]);
        }
    }
    return 0ULL;
}

static uint64_t hle_libc_wcschr(
    uint64_t ws_ptr, uint64_t wc, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ws_ptr == 0) return 0ULL;
    const uint16_t *w = (const uint16_t *)(uintptr_t)ws_ptr;
    uint16_t target = (uint16_t)wc;
    for (;; ++w) {
        if (*w == target) return (uint64_t)(uintptr_t)w;
        if (*w == 0U) return 0ULL;
    }
}

static uint64_t hle_libc_wcsrchr(
    uint64_t ws_ptr, uint64_t wc, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ws_ptr == 0) return 0ULL;
    const uint16_t *w    = (const uint16_t *)(uintptr_t)ws_ptr;
    const uint16_t *last = NULL;
    uint16_t target = (uint16_t)wc;
    for (;; ++w) {
        if (*w == target) last = w;
        if (*w == 0U) break;
    }
    return (uint64_t)(uintptr_t)last;
}

static uint64_t hle_libc_wcsstr(
    uint64_t hay_ptr, uint64_t needle_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (hay_ptr == 0 || needle_ptr == 0) return 0ULL;
    const uint16_t *h = (const uint16_t *)(uintptr_t)hay_ptr;
    const uint16_t *n = (const uint16_t *)(uintptr_t)needle_ptr;
    if (*n == 0U) return hay_ptr;
    size_t nlen = (size_t)hle_libc_wcslen(needle_ptr, 0, 0, 0, 0, 0, NULL);
    for (; *h != 0U; ++h) {
        if (*h == *n && hle_libc_wcsncmp((uint64_t)(uintptr_t)h, needle_ptr, nlen, 0, 0, 0, NULL) == 0ULL) {
            return (uint64_t)(uintptr_t)h;
        }
    }
    return 0ULL;
}

static uint64_t hle_libc_wmemcpy(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    return hle_libc_memcpy(dst, src, n * sizeof(uint16_t), rcx, r8, r9, ctx);
}

static uint64_t hle_libc_wmemmove(
    uint64_t dst, uint64_t src, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    return hle_libc_memmove(dst, src, n * sizeof(uint16_t), rcx, r8, r9, ctx);
}

static uint64_t hle_libc_wmemset(
    uint64_t dst, uint64_t wc, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (dst != 0 && n > 0) {
        uint16_t *d = (uint16_t *)(uintptr_t)dst;
        uint16_t  v = (uint16_t)wc;
        for (size_t i = 0; i < (size_t)n; ++i) d[i] = v;
    }
    return dst;
}

static uint64_t hle_libc_wmemcmp(
    uint64_t s1, uint64_t s2, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    const uint16_t *left = (const uint16_t *)(uintptr_t)s1;
    const uint16_t *right = (const uint16_t *)(uintptr_t)s2;
    for (uint64_t i = 0; i < n; ++i) {
        if (left[i] != right[i]) {
            return (uint64_t)(int64_t)((int)left[i] - (int)right[i]);
        }
    }
    return 0;
}

static uint64_t hle_libc_wmemchr(
    uint64_t input, uint64_t value, uint64_t n,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    const uint16_t *data = (const uint16_t *)(uintptr_t)input;
    if (!data) return 0;
    for (uint64_t i = 0; i < n; ++i) {
        if (data[i] == (uint16_t)value) return (uint64_t)(uintptr_t)&data[i];
    }
    return 0;
}

/* =========================================================================
 * 4. LP64 Numeric Parsing, Sort/Search, Rand, Env, Time & setjmp/longjmp
 * ========================================================================= */

static uint64_t parse_guest_int64(const char *str, char **endptr, int base, bool is_signed) {
    if (!str) return 0ULL;
    const char *p = str;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v') {
        p++;
    }
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }

    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
    } else if (base == 0) {
        base = (*p == '0') ? 8 : 10;
    }
    if (base < 2 || base > 36) base = 10;

    uint64_t acc = 0ULL;
    const char *digits_start = p;
    for (; *p != '\0'; ++p) {
        int d = -1;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (*p >= 'a' && *p <= 'z') d = 10 + (*p - 'a');
        else if (*p >= 'A' && *p <= 'Z') d = 10 + (*p - 'A');
        if (d < 0 || d >= base) break;
        acc = acc * (uint64_t)base + (uint64_t)d;
    }

    if (endptr) {
        *endptr = (char *)(uintptr_t)((p == digits_start) ? str : p);
    }
    if (neg) {
        return is_signed ? (uint64_t)(-(int64_t)acc) : (0ULL - acc);
    }
    return acc;
}

static uint64_t hle_libc_strtol(
    uint64_t s_ptr, uint64_t end_ptr, uint64_t base,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    char *ep = NULL;
    uint64_t res = parse_guest_int64((const char *)(uintptr_t)s_ptr, &ep, (int)base, true);
    if (end_ptr != 0) *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)ep;
    return res;
}

static uint64_t hle_libc_strtoul(
    uint64_t s_ptr, uint64_t end_ptr, uint64_t base,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    char *ep = NULL;
    uint64_t res = parse_guest_int64((const char *)(uintptr_t)s_ptr, &ep, (int)base, false);
    if (end_ptr != 0) *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)ep;
    return res;
}

static uint64_t hle_libc_atoi(
    uint64_t s_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    int32_t v = (int32_t)parse_guest_int64((const char *)(uintptr_t)s_ptr, NULL, 10, true);
    return (uint64_t)(int64_t)v;
}

static uint64_t hle_libc_atol(
    uint64_t s_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return parse_guest_int64((const char *)(uintptr_t)s_ptr, NULL, 10, true);
}

static size_t copy_narrow_from_wide16(const uint16_t *ws, char *buf, size_t cap) {
    if (!ws || cap == 0U) return 0U;
    size_t i = 0U;
    while (i + 1U < cap && ws[i] != 0U && ws[i] < 128U) {
        buf[i] = (char)ws[i];
        i++;
    }
    buf[i] = '\0';
    return i;
}

static uint64_t hle_libc_wcstol(
    uint64_t ws_ptr, uint64_t end_ptr, uint64_t base,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (ws_ptr == 0ULL) return 0ULL;
    const uint16_t *ws = (const uint16_t *)(uintptr_t)ws_ptr;
    char buf[128];
    (void)copy_narrow_from_wide16(ws, buf, sizeof(buf));
    char *ep = NULL;
    uint64_t res = parse_guest_int64(buf, &ep, (int)base, true);
    if (end_ptr != 0ULL) {
        size_t consumed = ep ? (size_t)(ep - buf) : 0U;
        *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)(ws + consumed);
    }
    return res;
}

static double parse_guest_float64(const char *str, const char **out_end, long pten) {
    if (!str) {
        if (out_end) *out_end = NULL;
        return 0.0;
    }
    const char *p = str;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    else if (*p == '+') { p++; }

    double val = 0.0;
    bool any = false;
    while (*p >= '0' && *p <= '9') {
        val = val * 10.0 + (double)(*p - '0');
        p++;
        any = true;
    }
    if (*p == '.') {
        p++;
        double frac = 0.1;
        while (*p >= '0' && *p <= '9') {
            val += (double)(*p - '0') * frac;
            frac *= 0.1;
            p++;
            any = true;
        }
    }
    if (any && (*p == 'e' || *p == 'E')) {
        const char *exp_start = p;
        p++;
        bool exp_neg = false;
        if (*p == '-') { exp_neg = true; p++; }
        else if (*p == '+') { p++; }
        if (*p >= '0' && *p <= '9') {
            long e = 0;
            while (*p >= '0' && *p <= '9') {
                if (e < 10000) e = e * 10 + (*p - '0');
                p++;
            }
            pten += exp_neg ? -e : e;
        } else {
            p = exp_start;
        }
    }
    if (!any) {
        if (out_end) *out_end = str;
        return 0.0;
    }
    if (pten != 0) {
        val *= pow(10.0, (double)pten);
    }
    if (out_end) *out_end = p;
    return neg ? -val : val;
}

static uint64_t hle_libc_Stod(
    uint64_t s_ptr, uint64_t end_ptr, uint64_t pten,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9;
    const char *s = (const char *)(uintptr_t)s_ptr;
    const char *ep = NULL;
    double v = parse_guest_float64(s, &ep, (long)(int64_t)pten);
    if (end_ptr != 0ULL) *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)ep;
    if (ctx) ctx->ymm[0].f64[0] = v;
    return 0ULL;
}

static uint64_t hle_libc_WStof(
    uint64_t ws_ptr, uint64_t end_ptr, uint64_t pten,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9;
    const uint16_t *ws = (const uint16_t *)(uintptr_t)ws_ptr;
    char buf[128];
    buf[0] = '\0';
    if (ws) (void)copy_narrow_from_wide16(ws, buf, sizeof(buf));
    const char *ep = NULL;
    double v = ws ? parse_guest_float64(buf, &ep, (long)(int64_t)pten) : 0.0;
    if (end_ptr != 0ULL && ws) {
        size_t consumed = ep ? (size_t)(ep - buf) : 0U;
        *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)(ws + consumed);
    }
    if (ctx) {
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = (float)v;
    }
    return 0ULL;
}

static uint64_t hle_libc_WStod(
    uint64_t ws_ptr, uint64_t end_ptr, uint64_t pten,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9;
    const uint16_t *ws = (const uint16_t *)(uintptr_t)ws_ptr;
    char buf[128];
    buf[0] = '\0';
    if (ws) (void)copy_narrow_from_wide16(ws, buf, sizeof(buf));
    const char *ep = NULL;
    double v = ws ? parse_guest_float64(buf, &ep, (long)(int64_t)pten) : 0.0;
    if (end_ptr != 0ULL && ws) {
        size_t consumed = ep ? (size_t)(ep - buf) : 0U;
        *(uint64_t *)(uintptr_t)end_ptr = (uint64_t)(uintptr_t)(ws + consumed);
    }
    if (ctx) ctx->ymm[0].f64[0] = v;
    return 0ULL;
}

static uint64_t hle_libc_qsort(
    uint64_t base_ptr, uint64_t nmemb, uint64_t size,
    uint64_t compar_rip, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9;
    if (base_ptr == 0 || nmemb <= 1ULL || size == 0 || compar_rip == 0) {
        return 0ULL;
    }
    bbios_guest_compar_runner_fn_t runner = bbios_hle_get_guest_compar_runner();
    if (!runner) {
        /* Never invoke a guest x86-64 RIP as a native ARM64 function pointer */
        return 0ULL;
    }

    uint8_t *arr = (uint8_t *)(uintptr_t)base_ptr;
    uint8_t *tmp = (uint8_t *)malloc((size_t)size);
    if (!tmp) return 0ULL;

    /* Shell sort invoking guest comparator safely through the CPU bridge hook */
    for (size_t gap = (size_t)(nmemb / 2ULL); gap > 0; gap /= 2U) {
        for (size_t i = gap; i < (size_t)nmemb; ++i) {
            memcpy(tmp, arr + i * (size_t)size, (size_t)size);
            size_t j = i;
            while (j >= gap) {
                uint8_t *lhs = arr + (j - gap) * (size_t)size;
                if (runner(ctx, compar_rip, (uint64_t)(uintptr_t)lhs, (uint64_t)(uintptr_t)tmp) <= 0) {
                    break;
                }
                memcpy(arr + j * (size_t)size, lhs, (size_t)size);
                j -= gap;
            }
            memcpy(arr + j * (size_t)size, tmp, (size_t)size);
        }
    }
    free(tmp);
    return 0ULL;
}

static uint64_t hle_libc_bsearch(
    uint64_t key_ptr, uint64_t base_ptr, uint64_t nmemb,
    uint64_t size, uint64_t compar_rip, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r9;
    if (key_ptr == 0 || base_ptr == 0 || nmemb == 0 || size == 0 || compar_rip == 0) {
        return 0ULL;
    }
    bbios_guest_compar_runner_fn_t runner = bbios_hle_get_guest_compar_runner();
    if (!runner) return 0ULL;

    size_t lo = 0;
    size_t hi = (size_t)nmemb;
    const uint8_t *arr = (const uint8_t *)(uintptr_t)base_ptr;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        uint64_t elem = (uint64_t)(uintptr_t)(arr + mid * (size_t)size);
        int cmp = runner(ctx, compar_rip, key_ptr, elem);
        if (cmp == 0) return elem;
        if (cmp < 0) hi = mid;
        else lo = mid + 1U;
    }
    return 0ULL;
}

static uint64_t hle_libc_srand(
    uint64_t seed, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    g_rand_state = (uint32_t)seed;
    return 0ULL;
}

static uint64_t hle_libc_rand(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    g_rand_state = g_rand_state * 1103515245U + 12345U;
    return (uint64_t)((g_rand_state >> 16) & 0x7FFFU);
}

static uint64_t hle_libc_getenv(
    uint64_t name_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)name_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL; /* NULL */
}

static uint64_t hle_libc_time(
    uint64_t out_tloc_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    struct timespec ts = {0, 0};
    timespec_get(&ts, TIME_UTC);
    uint64_t sec = (uint64_t)ts.tv_sec;
    if (out_tloc_ptr != 0) {
        *(uint64_t *)(uintptr_t)out_tloc_ptr = sec;
    }
    return sec;
}

static uint64_t hle_libc_clock(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_orbis_monotonic_usec();
}

static uint64_t hle_libc_localtime_s(
    uint64_t timer_ptr, uint64_t tm_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)timer_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (tm_ptr == 0) return 0ULL;
    int32_t *tm_out = (int32_t *)(uintptr_t)tm_ptr;
    memset(tm_out, 0, 56U);
    tm_out[3] = 1;   /* tm_mday = 1 */
    tm_out[5] = 126; /* tm_year = 2026 - 1900 */
    return tm_ptr;
}

static uint64_t hle_libc_setjmp(
    uint64_t env_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (env_ptr != 0 && ctx != NULL) {
        uint64_t *jb = (uint64_t *)(uintptr_t)env_ptr;
        jb[0] = ctx->rbx;
        jb[1] = ctx->rbp;
        jb[2] = ctx->r12;
        jb[3] = ctx->r13;
        jb[4] = ctx->r14;
        jb[5] = ctx->r15;
        jb[6] = ctx->rsp + 8ULL;                      /* Caller RSP after RET */
        jb[7] = *(const uint64_t *)(uintptr_t)ctx->rsp;/* Saved return RIP */
    }
    return 0ULL;
}

static uint64_t hle_libc_longjmp(
    uint64_t env_ptr, uint64_t val, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9;
    uint64_t ret = ((int32_t)val == 0) ? 1ULL : (uint64_t)(int64_t)(int32_t)val;
    if (env_ptr != 0 && ctx != NULL) {
        const uint64_t *jb = (const uint64_t *)(uintptr_t)env_ptr;
        ctx->rbx = jb[0];
        ctx->rbp = jb[1];
        ctx->r12 = jb[2];
        ctx->r13 = jb[3];
        ctx->r14 = jb[4];
        ctx->r15 = jb[5];
        ctx->rsp = jb[6];
        ctx->rip = jb[7];
    }
    return ret;
}

/* =========================================================================
 * 5. Virtualized Stdio (FILE* + System V AMD64 Safe sprintf/snprintf)
 * ========================================================================= */

static bbios_libc_file_t *resolve_libc_file(uint64_t stream_ptr) {
    if (stream_ptr == 0 || (stream_ptr & 0x7ULL) != 0ULL) return NULL;
    bbios_libc_file_t *f = (bbios_libc_file_t *)(uintptr_t)stream_ptr;
    if (f >= &g_libc_files[0] && f < &g_libc_files[BBIOS_MAX_LIBC_FILES] &&
        f->in_use && f->tag_magic == BBIOS_LIBC_FILE_HANDLE_TAG) {
        return f;
    }
    return NULL;
}

static uint64_t hle_libc_fopen(
    uint64_t path_ptr, uint64_t mode_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (path_ptr == 0 || mode_ptr == 0) return 0ULL;

    char host_path[1024];
    if (bbios_hle_translate_orbis_path((const char *)(uintptr_t)path_ptr, host_path, sizeof(host_path)) != 0) {
        return 0ULL;
    }

    const char *mode = (const char *)(uintptr_t)mode_ptr;
    FILE *fp = fopen(host_path, mode);
    if (!fp) return 0ULL;

    for (size_t i = 0; i < BBIOS_MAX_LIBC_FILES; ++i) {
        if (!g_libc_files[i].in_use) {
            g_libc_files[i].tag_magic = BBIOS_LIBC_FILE_HANDLE_TAG;
            g_libc_files[i].in_use    = true;
            g_libc_files[i].host_fp   = fp;
            return (uint64_t)(uintptr_t)&g_libc_files[i];
        }
    }
    fclose(fp);
    return 0ULL;
}

static uint64_t hle_libc_fclose(
    uint64_t stream_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (!f) return 0ULL;
    if (f->host_fp) fclose(f->host_fp);
    f->host_fp   = NULL;
    f->in_use    = false;
    f->tag_magic = 0;
    return 0ULL;
}

static uint64_t hle_libc_fread(
    uint64_t buf_ptr, uint64_t size, uint64_t nmemb,
    uint64_t stream_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (!f || !f->host_fp || buf_ptr == 0 || size == 0 || nmemb == 0) return 0ULL;
    return (uint64_t)fread((void *)(uintptr_t)buf_ptr, (size_t)size, (size_t)nmemb, f->host_fp);
}

static uint64_t hle_libc_fwrite(
    uint64_t buf_ptr, uint64_t size, uint64_t nmemb,
    uint64_t stream_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0 || size == 0 || nmemb == 0) return 0ULL;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (f && f->host_fp) {
        return (uint64_t)fwrite((const void *)(uintptr_t)buf_ptr, (size_t)size, (size_t)nmemb, f->host_fp);
    }
    return nmemb; /* Dummy _Stdout / _Stderr stream succeeds */
}

static uint64_t hle_libc_fseek(
    uint64_t stream_ptr, uint64_t offset, uint64_t whence,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (!f || !f->host_fp) return (uint64_t)(int64_t)(-1LL);
    int w = (whence == 1) ? SEEK_CUR : ((whence == 2) ? SEEK_END : SEEK_SET);
#if defined(_WIN32)
    return (_fseeki64(f->host_fp, (__int64)(int64_t)offset, w) == 0) ? 0ULL : (uint64_t)(int64_t)(-1LL);
#else
    return (fseeko(f->host_fp, (off_t)(int64_t)offset, w) == 0) ? 0ULL : (uint64_t)(int64_t)(-1LL);
#endif
}

static uint64_t hle_libc_ftell(
    uint64_t stream_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (!f || !f->host_fp) return (uint64_t)(int64_t)(-1LL);
#if defined(_WIN32)
    return (uint64_t)_ftelli64(f->host_fp);
#else
    return (uint64_t)ftello(f->host_fp);
#endif
}

static uint64_t hle_libc_fflush(
    uint64_t stream_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_libc_file_t *f = resolve_libc_file(stream_ptr);
    if (f && f->host_fp) fflush(f->host_fp);
    return 0ULL;
}

static uint64_t hle_libc_rewind(
    uint64_t stream_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)hle_libc_fseek(stream_ptr, 0ULL, 0ULL, rcx, r8, r9, ctx);
    (void)rsi; (void)rdx;
    return 0ULL;
}

static uint64_t hle_libc_stdio_zero_stub(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL;
}

static size_t format_sysv_string(
    char       *dst,
    size_t      cap,
    const char *fmt,
    const uint64_t *gp_args,
    size_t      gp_count,
    const uint64_t *stack_overflow
) {
    if (!fmt) {
        if (dst && cap > 0) dst[0] = '\0';
        return 0;
    }

    size_t out_len = 0;
    size_t arg_idx = 0;

    #define APPEND_CH(ch_val) do { \
        if (dst && (out_len + 1U) < cap) dst[out_len] = (ch_val); \
        out_len++; \
    } while (0)

    #define NEXT_GP_ARG() \
        ((arg_idx < gp_count) ? gp_args[arg_idx++] : \
         (stack_overflow ? stack_overflow[(arg_idx++) - gp_count] : 0ULL))

    for (const char *p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            APPEND_CH(*p);
            continue;
        }
        p++;
        if (*p == '\0') break;
        if (*p == '%') {
            APPEND_CH('%');
            continue;
        }

        /* Parse optional flags, width, precision & length modifiers */
        bool zero_pad = (*p == '0');
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') p++;
        int width = 0;
        if (*p == '*') { width = (int)NEXT_GP_ARG(); p++; }
        else { while (*p >= '0' && *p <= '9') { width = width * 10 + (*p - '0'); p++; } }
        if (*p == '.') {
            p++;
            if (*p == '*') { (void)NEXT_GP_ARG(); p++; }
            else { while (*p >= '0' && *p <= '9') p++; }
        }
        int long_cnt = 0;
        while (*p == 'l' || *p == 'h' || *p == 'z' || *p == 't') {
            if (*p == 'l' || *p == 'z' || *p == 't') long_cnt++;
            p++;
        }

        char spec = *p;
        if (spec == '\0') break;

        char num_buf[64];
        if (spec == 's') {
            uint64_t sp = NEXT_GP_ARG();
            const char *s = sp ? (const char *)(uintptr_t)sp : "(null)";
            while (*s) APPEND_CH(*s++);
        } else if (spec == 'c') {
            char c = (char)NEXT_GP_ARG();
            APPEND_CH(c);
        } else if (spec == 'd' || spec == 'i') {
            uint64_t raw = NEXT_GP_ARG();
            int64_t val = (long_cnt > 0) ? (int64_t)raw : (int64_t)(int32_t)raw;
            snprintf(num_buf, sizeof(num_buf), zero_pad ? "%0*lld" : "%*lld", width, (long long)val);
            for (const char *q = num_buf; *q; ++q) APPEND_CH(*q);
        } else if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p') {
            uint64_t raw = NEXT_GP_ARG();
            uint64_t val = (long_cnt > 0 || spec == 'p') ? raw : (uint64_t)(uint32_t)raw;
            if (spec == 'p') {
                snprintf(num_buf, sizeof(num_buf), "0x%llx", (unsigned long long)val);
            } else if (spec == 'x') {
                snprintf(num_buf, sizeof(num_buf), zero_pad ? "%0*llx" : "%*llx", width, (unsigned long long)val);
            } else if (spec == 'X') {
                snprintf(num_buf, sizeof(num_buf), zero_pad ? "%0*llX" : "%*llX", width, (unsigned long long)val);
            } else {
                snprintf(num_buf, sizeof(num_buf), zero_pad ? "%0*llu" : "%*llu", width, (unsigned long long)val);
            }
            for (const char *q = num_buf; *q; ++q) APPEND_CH(*q);
        } else {
            APPEND_CH('%');
            APPEND_CH(spec);
        }
    }

    if (dst && cap > 0) {
        dst[(out_len < cap) ? out_len : (cap - 1U)] = '\0';
    }

    #undef NEXT_GP_ARG
    #undef APPEND_CH
    return out_len;
}

static uint64_t hle_libc_snprintf(
    uint64_t buf_ptr, uint64_t cap, uint64_t fmt_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t gp[3] = { rcx, r8, r9 };
    const uint64_t *stk = (ctx && ctx->rsp != 0) ? (const uint64_t *)(uintptr_t)(ctx->rsp + 8ULL) : NULL;
    size_t n = format_sysv_string(
        (char *)(uintptr_t)buf_ptr,
        (size_t)cap,
        (const char *)(uintptr_t)fmt_ptr,
        gp, 3, stk
    );
    return (uint64_t)n;
}

static uint64_t hle_libc_sprintf(
    uint64_t buf_ptr, uint64_t fmt_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t gp[4] = { rdx, rcx, r8, r9 };
    const uint64_t *stk = (ctx && ctx->rsp != 0) ? (const uint64_t *)(uintptr_t)(ctx->rsp + 8ULL) : NULL;
    size_t n = format_sysv_string(
        (char *)(uintptr_t)buf_ptr,
        65536U,
        (const char *)(uintptr_t)fmt_ptr,
        gp, 4, stk
    );
    return (uint64_t)n;
}

static uint64_t hle_libc_vsnprintf(
    uint64_t buf_ptr, uint64_t cap, uint64_t fmt_ptr,
    uint64_t va_list_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    /* System V AMD64 va_list: { uint32_t gp_offset; uint32_t fp_offset; void *overflow; void *reg_save; } */
    uint64_t gp[6] = {0};
    size_t gp_avail = 0;
    const uint64_t *overflow = NULL;
    if (va_list_ptr != 0) {
        const uint32_t *va32 = (const uint32_t *)(uintptr_t)va_list_ptr;
        const uint64_t *va64 = (const uint64_t *)(uintptr_t)va_list_ptr;
        uint32_t gp_off      = va32[0];
        overflow             = (const uint64_t *)(uintptr_t)va64[1];
        const uint8_t *regs  = (const uint8_t *)(uintptr_t)va64[2];
        if (regs != NULL && gp_off < 48U) {
            while (gp_off < 48U && gp_avail < 6U) {
                gp[gp_avail++] = *(const uint64_t *)(const void *)(regs + gp_off);
                gp_off += 8U;
            }
        }
    }
    size_t n = format_sysv_string(
        (char *)(uintptr_t)buf_ptr,
        (size_t)cap,
        (const char *)(uintptr_t)fmt_ptr,
        gp, gp_avail, overflow
    );
    return (uint64_t)n;
}

static uint64_t hle_libc_vsprintf(
    uint64_t buf_ptr, uint64_t fmt_ptr, uint64_t va_list_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx;
    return hle_libc_vsnprintf(buf_ptr, 65536ULL, fmt_ptr, va_list_ptr, r8, r9, ctx);
}

static uint64_t hle_libc_printf(
    uint64_t fmt_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    char tmp[1024];
    uint64_t gp[5] = { rsi, rdx, rcx, r8, r9 };
    const uint64_t *stk = (ctx && ctx->rsp != 0) ? (const uint64_t *)(uintptr_t)(ctx->rsp + 8ULL) : NULL;
    size_t n = format_sysv_string(tmp, sizeof(tmp), (const char *)(uintptr_t)fmt_ptr, gp, 5, stk);
    return (uint64_t)n;
}

/* =========================================================================
 * 6. C11 / Dinkumware Mutex, Cond & TSS (Backed by darwin_sync_kqueue)
 * ========================================================================= */

static uint64_t hle_libc_mtx_init(
    uint64_t mtx_ptr, uint64_t mtype, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)mtype; (void)rdx;
    /* Delegate to Orbis recursive-capable pthread mutex init; C11 thrd_success == 0 */
    uint64_t rc = bbios_thunk_scePthreadMutexInit(mtx_ptr, 0ULL, 0ULL, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL; /* thrd_success = 0, thrd_error = 2 */
}

static uint64_t hle_libc_mtx_lock(
    uint64_t mtx_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadMutexLock(mtx_ptr, rsi, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_mtx_trylock(
    uint64_t mtx_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadMutexTrylock(mtx_ptr, rsi, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 1ULL; /* thrd_busy = 1 */
}

static uint64_t hle_libc_mtx_unlock(
    uint64_t mtx_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadMutexUnlock(mtx_ptr, rsi, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_mtx_destroy(
    uint64_t mtx_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    return bbios_thunk_scePthreadMutexDestroy(mtx_ptr, rsi, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_libc_cnd_init(
    uint64_t cnd_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx;
    uint64_t rc = bbios_thunk_scePthreadCondInit(cnd_ptr, 0ULL, 0ULL, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_cnd_wait(
    uint64_t cnd_ptr, uint64_t mtx_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadCondWait(cnd_ptr, mtx_ptr, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_cnd_signal(
    uint64_t cnd_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadCondSignal(cnd_ptr, rsi, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_cnd_broadcast(
    uint64_t cnd_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_scePthreadCondBroadcast(cnd_ptr, rsi, rdx, rcx, r8, r9, ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : 2ULL;
}

static uint64_t hle_libc_cnd_destroy(
    uint64_t cnd_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    return bbios_thunk_scePthreadCondDestroy(cnd_ptr, rsi, rdx, rcx, r8, r9, ctx);
}

static uint64_t hle_libc_tss_create(
    uint64_t out_key_ptr, uint64_t dtor_rip, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_key_ptr == 0) return 2ULL;
    for (uint32_t i = 0; i < BBIOS_MAX_TSS_KEYS; ++i) {
        if (!g_tss_slots[i].in_use) {
            g_tss_slots[i].in_use   = true;
            g_tss_slots[i].dtor_rip = dtor_rip;
            t_tss_values[i]         = 0ULL;
            *(uint32_t *)(uintptr_t)out_key_ptr = i + 1U;
            return 0ULL;
        }
    }
    return 2ULL;
}

static uint64_t hle_libc_tss_get(
    uint64_t key, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (key == 0 || key > BBIOS_MAX_TSS_KEYS || !g_tss_slots[key - 1U].in_use) {
        return 0ULL;
    }
    return t_tss_values[key - 1U];
}

static uint64_t hle_libc_tss_set(
    uint64_t key, uint64_t val, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (key == 0 || key > BBIOS_MAX_TSS_KEYS || !g_tss_slots[key - 1U].in_use) {
        return 2ULL;
    }
    t_tss_values[key - 1U] = val;
    return 0ULL;
}

static uint64_t hle_libc_tss_delete(
    uint64_t key, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (key >= 1U && key <= BBIOS_MAX_TSS_KEYS) {
        g_tss_slots[key - 1U].in_use = false;
        t_tss_values[key - 1U]       = 0ULL;
    }
    return 0ULL;
}

/* =========================================================================
 * 7. System V AMD64 XMM0/XMM1 IEEE-754 Math Primitives (-fno-fast-math)
 * ========================================================================= */

#define DEF_UNARY_F32_MATH(fn_name, c_expr) \
    static uint64_t fn_name( \
        uint64_t rdi, uint64_t rsi, uint64_t rdx, \
        uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx \
    ) { \
        (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; \
        if (ctx) { \
            float x = ctx->ymm[0].f32[0]; \
            ctx->ymm[0].u64[0] = 0ULL; \
            ctx->ymm[0].f32[0] = (c_expr); \
        } \
        return 0ULL; \
    }

#define DEF_UNARY_F64_MATH(fn_name, c_expr) \
    static uint64_t fn_name( \
        uint64_t rdi, uint64_t rsi, uint64_t rdx, \
        uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx \
    ) { \
        (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; \
        if (ctx) { \
            double x = ctx->ymm[0].f64[0]; \
            ctx->ymm[0].f64[0] = (c_expr); \
        } \
        return 0ULL; \
    }

DEF_UNARY_F32_MATH(hle_math_sqrtf,  sqrtf(x))
DEF_UNARY_F64_MATH(hle_math_sqrt,   sqrt(x))
DEF_UNARY_F32_MATH(hle_math_fabsf,  fabsf(x))
DEF_UNARY_F64_MATH(hle_math_fabs,   fabs(x))
DEF_UNARY_F32_MATH(hle_math_floorf, floorf(x))
DEF_UNARY_F64_MATH(hle_math_floor,  floor(x))
DEF_UNARY_F32_MATH(hle_math_ceilf,  ceilf(x))
DEF_UNARY_F64_MATH(hle_math_ceil,   ceil(x))
DEF_UNARY_F32_MATH(hle_math_tanf,   tanf(x))
DEF_UNARY_F64_MATH(hle_math_tan,    tan(x))
DEF_UNARY_F32_MATH(hle_math_acosf,  acosf(x))
DEF_UNARY_F64_MATH(hle_math_acos,   acos(x))
DEF_UNARY_F32_MATH(hle_math_asinf,  asinf(x))
DEF_UNARY_F64_MATH(hle_math_asin,   asin(x))
DEF_UNARY_F32_MATH(hle_math_atanf,  atanf(x))
DEF_UNARY_F64_MATH(hle_math_atan,   atan(x))
DEF_UNARY_F32_MATH(hle_math_expf,   expf(x))
DEF_UNARY_F64_MATH(hle_math_exp,    exp(x))
DEF_UNARY_F32_MATH(hle_math_exp2f,  exp2f(x))
DEF_UNARY_F64_MATH(hle_math_exp2,   exp2(x))
DEF_UNARY_F32_MATH(hle_math_sinf,   sinf(x))
DEF_UNARY_F32_MATH(hle_math_cosf,   cosf(x))
DEF_UNARY_F64_MATH(hle_math_sin,    sin(x))
DEF_UNARY_F64_MATH(hle_math_cos,    cos(x))

/* Dinkumware _Sin(double x, unsigned int quadrant) -> sin/cos */
static uint64_t hle_math_dinkum_sin(
    uint64_t quad, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        double x = ctx->ymm[0].f64[0];
        double r = ((quad & 1ULL) != 0ULL) ? cos(x) : sin(x);
        if ((quad & 2ULL) != 0ULL) r = -r;
        ctx->ymm[0].f64[0] = r;
    }
    return 0ULL;
}

static uint64_t hle_math_atan2f(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float y = ctx->ymm[0].f32[0];
        float x = ctx->ymm[1].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = atan2f(y, x);
    }
    return 0ULL;
}

static uint64_t hle_math_atan2(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        ctx->ymm[0].f64[0] = atan2(ctx->ymm[0].f64[0], ctx->ymm[1].f64[0]);
    }
    return 0ULL;
}

static uint64_t hle_math_powf(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float y = ctx->ymm[1].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = powf(x, y);
    }
    return 0ULL;
}

static uint64_t hle_math_pow(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        ctx->ymm[0].f64[0] = pow(ctx->ymm[0].f64[0], ctx->ymm[1].f64[0]);
    }
    return 0ULL;
}

static uint64_t hle_math_fmodf(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float y = ctx->ymm[1].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = fmodf(x, y);
    }
    return 0ULL;
}

static uint64_t hle_math_fmod(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        ctx->ymm[0].f64[0] = fmod(ctx->ymm[0].f64[0], ctx->ymm[1].f64[0]);
    }
    return 0ULL;
}

/* Dinkumware _FSin(float x, unsigned int quadrant) -> sinf/cosf */
static uint64_t hle_math_dinkum_fsin(
    uint64_t quad, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float r = ((quad & 1ULL) != 0ULL) ? cosf(x) : sinf(x);
        if ((quad & 2ULL) != 0ULL) r = -r;
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = r;
    }
    return 0ULL;
}

static uint64_t hle_math_dinkum_flog(
    uint64_t base_flag, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float result = (int32_t)base_flag == 0 ? logf(x) : log10f(x);
        ctx->ymm[0].u64[0] = 0;
        ctx->ymm[0].f32[0] = result;
    }
    return 0;
}

static uint64_t hle_math_dinkum_log(
    uint64_t base_flag, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        double x = ctx->ymm[0].f64[0];
        ctx->ymm[0].f64[0] = ((int32_t)base_flag == 0) ? log(x) : log10(x);
    }
    return 0ULL;
}

static uint64_t hle_math_ldexpf(
    uint64_t exp_val, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = x * exp2f((float)(int32_t)exp_val);
    }
    return 0ULL;
}

static uint64_t hle_math_ldexp(
    uint64_t exp_val, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        double x = ctx->ymm[0].f64[0];
        ctx->ymm[0].f64[0] = x * exp2((double)(int32_t)exp_val);
    }
    return 0ULL;
}

static uint64_t hle_math_modff(
    uint64_t iptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float int_part = (x >= 0.0f) ? floorf(x) : ceilf(x);
        if (iptr != 0ULL) *(float *)(uintptr_t)iptr = int_part;
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = x - int_part;
    }
    return 0ULL;
}

static uint64_t hle_math_modf(
    uint64_t iptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        double x = ctx->ymm[0].f64[0];
        double int_part = (x >= 0.0) ? floor(x) : ceil(x);
        if (iptr != 0ULL) *(double *)(uintptr_t)iptr = int_part;
        ctx->ymm[0].f64[0] = x - int_part;
    }
    return 0ULL;
}

static uint64_t hle_math_tanhf(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float ep = expf(x), em = expf(-x);
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = (ep - em) / (ep + em);
    }
    return 0ULL;
}

static uint64_t hle_math_dinkum_fcosh(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float y = ctx->ymm[1].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = y * 0.5f * (expf(x) + expf(-x));
    }
    return 0ULL;
}

static uint64_t hle_math_dinkum_fsinh(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        float x = ctx->ymm[0].f32[0];
        float y = ctx->ymm[1].f32[0];
        ctx->ymm[0].u64[0] = 0ULL;
        ctx->ymm[0].f32[0] = y * 0.5f * (expf(x) - expf(-x));
    }
    return 0ULL;
}

/* =========================================================================
 * 7b. Sony / Dinkumware Locale & Ctype Tables (_Getpctype / _Getptolower / _Getptoupper)
 * ========================================================================= */

static bool    s_ctype_ready = false;
static int16_t s_dinkum_ctype[258];
static int16_t s_dinkum_tolower[258];
static int16_t s_dinkum_toupper[258];
static const char s_ok_err_str[] = "Success";

static void ensure_dinkum_tables(void) {
    if (s_ctype_ready) return;
    s_dinkum_ctype[0]   = 0;
    s_dinkum_tolower[0] = -1;
    s_dinkum_toupper[0] = -1;
    for (int c = 0; c < 256; ++c) {
        int16_t mask = 0;
        if (c >= 'A' && c <= 'Z') mask |= 0x01; /* _UP */
        if (c >= 'a' && c <= 'z') mask |= 0x02; /* _LO */
        if (c >= '0' && c <= '9') mask |= 0x04; /* _DI */
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') mask |= 0x08; /* _SP/_CN */
        if ((c >= 0 && c <= 0x1F) || c == 0x7F) mask |= 0x20; /* _BB */
        if (c == ' ') mask |= 0x40;
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) mask |= 0x80; /* _XD */
        if (c >= 0x21 && c <= 0x7E && !(mask & (0x01 | 0x02 | 0x04))) mask |= 0x10; /* _PU */
        s_dinkum_ctype[c + 1]   = mask;
        s_dinkum_tolower[c + 1] = (int16_t)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
        s_dinkum_toupper[c + 1] = (int16_t)((c >= 'a' && c <= 'z') ? (c - 'a' + 'A') : c);
    }
    s_ctype_ready = true;
}

static uint64_t hle_libc_Getpctype(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    ensure_dinkum_tables();
    return (uint64_t)(uintptr_t)&s_dinkum_ctype[1];
}

static uint64_t hle_libc_Getptolower(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    ensure_dinkum_tables();
    return (uint64_t)(uintptr_t)&s_dinkum_tolower[1];
}

static uint64_t hle_libc_Getptoupper(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    ensure_dinkum_tables();
    return (uint64_t)(uintptr_t)&s_dinkum_toupper[1];
}

static uint64_t hle_libc_strerror(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)s_ok_err_str;
}

static uint64_t hle_libc_ldiv(
    uint64_t numer, uint64_t denom, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9;
    int64_t d = (int64_t)denom;
    if (d == 0 || ((int64_t)numer == INT64_MIN && d == -1)) {
        if (ctx) ctx->rdx = 0ULL;
        return 0ULL;
    }
    int64_t q = (int64_t)numer / d;
    int64_t r = (int64_t)numer % d;
    if (ctx) ctx->rdx = (uint64_t)r;
    return (uint64_t)q;
}

void bbios_register_libc_nids(void) {
    /* Lifecycle & Itanium C++ ABI */
    bbios_hle_register_nid("libc", "grCJC3S1pWE", "init_env", hle_libc_init_env);
    bbios_hle_register_nid("libc", "bzQExy189ZI", "_init_env", hle_libc_init_env);
    bbios_hle_register_nid("libc", "RPs6+NCB5Ns", "_sceLibcInit", hle_libc_init_env);
    bbios_hle_register_nid("libc", "XKRegsFpEpk", "catchReturnFromMain", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "8G2LB+A3rzg", "atexit", hle_libc_atexit);
    bbios_hle_register_nid("libc", "tsvEmnenz48", "__cxa_atexit", hle_libc_cxa_atexit);
    bbios_hle_register_nid("libc", "H2e8t5ScQGc", "__cxa_finalize", hle_libc_cxa_finalize);
    bbios_hle_register_nid("libc", "3GPpjQdAMTw", "__cxa_guard_acquire", hle_libc_cxa_guard_acquire);
    bbios_hle_register_nid("libc", "9rAeANT2tyE", "__cxa_guard_release", hle_libc_cxa_guard_release);
    bbios_hle_register_nid("libc", "2emaaluWzUw", "__cxa_guard_abort", hle_libc_cxa_guard_abort);
    bbios_hle_register_nid("libc", "zr094EQ39Ww", "__cxa_pure_virtual", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "cfAXurvfl5o", "__cxa_allocate_exception", hle_libc_malloc);
    bbios_hle_register_nid("libc", "vkuuLfhnSZI", "__cxa_throw", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "ZL9FV4mJXxo", "__cxa_rethrow", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "3cUUypQzMiI", "__cxa_begin_catch", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "lX+4FNUklF0", "__cxa_end_catch", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "qYhnoevd9bI", "_ZSt9terminatev", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "XwLA5cTHjt4", "__gxx_personality_v0", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "uMei1W9uyNo", "exit", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "wZi5ly2guNw", "_Exit", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "6Z83sYWFlA8", "_exit", hle_libc_halt_guest);
    bbios_hle_register_nid("libc", "L1SBTkC+Cvw", "abort", hle_libc_halt_guest);

    /* Heap, C++ new/delete & sceLibcMspace* */
    bbios_hle_register_nid("libc", "gQX+4GDQjpM", "malloc", hle_libc_malloc);
    bbios_hle_register_nid("libc", "tIhsqj0qsFE", "free", hle_libc_free);
    bbios_hle_register_nid("libc", "2X5agFjKxMc", "calloc", hle_libc_calloc);
    bbios_hle_register_nid("libc", "Y7aJ1uydPMo", "realloc", hle_libc_realloc);
    bbios_hle_register_nid("libc", "cVSk9y8URbc", "posix_memalign", hle_libc_posix_memalign);
    bbios_hle_register_nid("libc", "2Btkg8k24Zg", "aligned_alloc", hle_libc_memalign);
    bbios_hle_register_nid("libc", "Ujf3KzMvRmI", "memalign", hle_libc_memalign);

    bbios_hle_register_nid("libc", "fJnpuVVBbKk", "_Znwm", hle_libc_malloc);
    bbios_hle_register_nid("libc", "hdm0YfMa7TQ", "_Znam", hle_libc_malloc);
    bbios_hle_register_nid("libc", "z+P+xCnWLBk", "_ZdlPv", hle_libc_free);
    bbios_hle_register_nid("libc", "MLWl90SFWNE", "_ZdaPv", hle_libc_free);
    bbios_hle_register_nid("libc", "ryUxD-60bKM", "_ZnwmRKSt9nothrow_t", hle_libc_malloc);
    bbios_hle_register_nid("libc", "Jh5qUcwiSEk", "_ZnamRKSt9nothrow_t", hle_libc_malloc);
    bbios_hle_register_nid("libc", "McsGnqV6yRE", "_ZdlPvRKSt9nothrow_t", hle_libc_free);
    bbios_hle_register_nid("libc", "m-fSo3EbxNA", "_ZdaPvRKSt9nothrow_t", hle_libc_free);

    bbios_hle_register_nid("libc", "-hn1tcVHq5Q", "sceLibcMspaceCreate", hle_mspace_create);
    bbios_hle_register_nid("libc", "W6SiVSiCDtI", "sceLibcMspaceDestroy", hle_mspace_destroy);
    bbios_hle_register_nid("libc", "OJjm-QOIHlI", "sceLibcMspaceMalloc", hle_mspace_malloc);
    bbios_hle_register_nid("libc", "Vla-Z+eXlxo", "sceLibcMspaceFree", hle_mspace_free);
    bbios_hle_register_nid("libc", "LYo3GhIlB38", "sceLibcMspaceCalloc", hle_mspace_calloc);
    bbios_hle_register_nid("libc", "gigoVHZvVPE", "sceLibcMspaceRealloc", hle_mspace_realloc);
    bbios_hle_register_nid("libc", "iF1iQHzxBJU", "sceLibcMspaceMemalign", hle_mspace_memalign);
    bbios_hle_register_nid("libc", "qWESlyXMI3E", "sceLibcMspacePosixMemalign", hle_mspace_posix_memalign);

    /* Memory & Narrow / Wide Strings */
    bbios_hle_register_nid("libc", "Q3VBxCXhUHs", "memcpy", hle_libc_memcpy);
    bbios_hle_register_nid("libc", "+P6FRGH4LfA", "memmove", hle_libc_memmove);
    bbios_hle_register_nid("libc", "8zTFvBIAIN8", "memset", hle_libc_memset);
    bbios_hle_register_nid("libc", "DfivPArhucg", "memcmp", hle_libc_memcmp);
    bbios_hle_register_nid("libc", "8u8lPzUEq+U", "memchr", hle_libc_memchr);

    bbios_hle_register_nid("libc", "j4ViWNHEgww", "strlen", hle_libc_strlen);
    bbios_hle_register_nid("libc", "kiZSXIWd9vg", "strcpy", hle_libc_strcpy);
    bbios_hle_register_nid("libc", "6sJWiWSRuqk", "strncpy", hle_libc_strncpy);
    bbios_hle_register_nid("libc", "Ls4tzzhimqQ", "strcat", hle_libc_strcat);
    bbios_hle_register_nid("libc", "kHg45qPC6f0", "strncat", hle_libc_strncat);
    bbios_hle_register_nid("libc", "Ovb2dSJOAuE", "strcmp", hle_libc_strcmp);
    bbios_hle_register_nid("libc", "aesyjrHVWy4", "strncmp", hle_libc_strncmp);
    bbios_hle_register_nid("libc", "AV6ipCNa4Rw", "strcasecmp", hle_libc_strcasecmp);
    bbios_hle_register_nid("libc", "pXvbDfchu6k", "strncasecmp", hle_libc_strncasecmp);
    bbios_hle_register_nid("libc", "ob5xAW4ln-0", "strchr", hle_libc_strchr);
    bbios_hle_register_nid("libc", "9yDWMxEFdJU", "strrchr", hle_libc_strrchr);
    bbios_hle_register_nid("libc", "viiwFMaNamA", "strstr", hle_libc_strstr);
    bbios_hle_register_nid("libc", "kDZvoVssCgQ", "strpbrk", hle_libc_strpbrk);
    bbios_hle_register_nid("libc", "-kU6bB4M-+k", "strspn", hle_libc_strspn);
    bbios_hle_register_nid("libc", "q0F6yS-rCms", "strcspn", hle_libc_strcspn);
    bbios_hle_register_nid("libc", "oVkZ8W8-Q8A", "strtok", hle_libc_strtok);

    bbios_hle_register_nid("libc", "WkkeywLJcgU", "wcslen", hle_libc_wcslen);
    bbios_hle_register_nid("libc", "FM5NPnLqBc8", "wcscpy", hle_libc_wcscpy);
    bbios_hle_register_nid("libc", "0nV21JjYCH8", "wcsncpy", hle_libc_wcsncpy);
    bbios_hle_register_nid("libc", "pNtJdE3x49E", "wcscmp", hle_libc_wcscmp);
    bbios_hle_register_nid("libc", "E8wCoUEbfzk", "wcsncmp", hle_libc_wcsncmp);
    bbios_hle_register_nid("libc", "Ezzq78ZgHPs", "wcschr", hle_libc_wcschr);
    bbios_hle_register_nid("libc", "g3ShSirD50I", "wcsrchr", hle_libc_wcsrchr);
    bbios_hle_register_nid("libc", "WDpobjImAb4", "wcsstr", hle_libc_wcsstr);
    bbios_hle_register_nid("libc", "fL3O02ypZFE", "wmemcpy", hle_libc_wmemcpy);
    bbios_hle_register_nid("libc", "Noj9PsJrsa8", "wmemmove", hle_libc_wmemmove);
    bbios_hle_register_nid("libc", "Al8MZJh-4hM", "wmemset", hle_libc_wmemset);
    bbios_hle_register_nid("libc", "QJ5xVfKkni0", "wmemcmp", hle_libc_wmemcmp);
    bbios_hle_register_nid("libc", "fnUEjBCNRVU", "wmemchr", hle_libc_wmemchr);

    /* Numeric Parsing, Algorithms, Rand, Env, Time & setjmp */
    bbios_hle_register_nid("libc", "mXlxhmLNMPg", "strtol", hle_libc_strtol);
    bbios_hle_register_nid("libc", "QxmSHBCuKTk", "strtoul", hle_libc_strtoul);
    bbios_hle_register_nid("libc", "VOBg+iNwB-4", "strtoll", hle_libc_strtol);
    bbios_hle_register_nid("libc", "5OqszGpy7Mg", "strtoull", hle_libc_strtoul);
    bbios_hle_register_nid("libc", "zlfEH8FmyUA", "_Stoul", hle_libc_strtoul);
    bbios_hle_register_nid("libc", "q+9E0X3aWpU", "_Stoull", hle_libc_strtoul);
    bbios_hle_register_nid("libc", "7pNKcscKrf8", "_Stoll", hle_libc_strtol);
    bbios_hle_register_nid("libc", "fPxypibz2MY", "atoi", hle_libc_atoi);
    bbios_hle_register_nid("libc", "+my9jdHCMIQ", "atol", hle_libc_atol);
    bbios_hle_register_nid("libc", "fLcU5G6Qrjs", "atoll", hle_libc_atol);
    bbios_hle_register_nid("libc", "d3dMyWORw8A", "wcstol", hle_libc_wcstol);
    bbios_hle_register_nid("libc", "34nH7v2xvNQ", "wcstoll", hle_libc_wcstol);
    bbios_hle_register_nid("libc", "c41UEHVtiEA", "_Stod", hle_libc_Stod);
    bbios_hle_register_nid("libc", "GUuiOcxL-r0", "_WStof", hle_libc_WStof);
    bbios_hle_register_nid("libc", "4nRn+exUJAM", "_WStod", hle_libc_WStod);

    bbios_hle_register_nid("libc", "AEJdIVZTEmo", "qsort", hle_libc_qsort);
    bbios_hle_register_nid("libc", "NesIgTmfF0Q", "bsearch", hle_libc_bsearch);
    bbios_hle_register_nid("libc", "cpCOXWMgha0", "rand", hle_libc_rand);
    bbios_hle_register_nid("libc", "VPbJwTCgME0", "srand", hle_libc_srand);
    bbios_hle_register_nid("libc", "smbQukfxYJM", "getenv", hle_libc_getenv);
    bbios_hle_register_nid("libc", "wLlFkwG9UcQ", "time", hle_libc_time);
    bbios_hle_register_nid("libc", "QZP6I9ZZxpE", "clock", hle_libc_clock);
    bbios_hle_register_nid("libc", "fiiNDnNBKVY", "localtime_s", hle_libc_localtime_s);
    bbios_hle_register_nid("libc", "gNQ1V2vfXDE", "setjmp", hle_libc_setjmp);
    bbios_hle_register_nid("libc", "lKEN2IebgJ0", "longjmp", hle_libc_longjmp);

    /* Stdio & Formatting */
    bbios_hle_register_nid("libc", "xeYO4u7uyJ0", "fopen", hle_libc_fopen);
    bbios_hle_register_nid("libc", "uodLYyUip20", "fclose", hle_libc_fclose);
    bbios_hle_register_nid("libc", "lbB+UlZqVG0", "fread", hle_libc_fread);
    bbios_hle_register_nid("libc", "MpxhMh8QFro", "fwrite", hle_libc_fwrite);
    bbios_hle_register_nid("libc", "rQFVBXp-Cxg", "fseek", hle_libc_fseek);
    bbios_hle_register_nid("libc", "Qazy8LmXTvw", "ftell", hle_libc_ftell);
    bbios_hle_register_nid("libc", "MUjC4lbHrK4", "fflush", hle_libc_fflush);
    bbios_hle_register_nid("libc", "3QIPIh-GDjw", "rewind", hle_libc_rewind);
    bbios_hle_register_nid("libc", "LxcEU+ICu8U", "feof", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "AHxyhN96dy4", "ferror", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "St9nbxSoezk", "clearerr", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "QMFyLoqNxIg", "setvbuf", hle_libc_stdio_zero_stub);

    bbios_hle_register_nid("libc", "hcuQgD53UxM", "printf", hle_libc_printf);
    bbios_hle_register_nid("libc", "tcVi5SivF7Q", "sprintf", hle_libc_sprintf);
    bbios_hle_register_nid("libc", "eLdDw6l0-bU", "snprintf", hle_libc_snprintf);
    bbios_hle_register_nid("libc", "Q2V+iqvjgC0", "vsnprintf", hle_libc_vsnprintf);
    bbios_hle_register_nid("libc", "jbz9I9vkqkk", "vsprintf", hle_libc_vsprintf);
    bbios_hle_register_nid("libc", "GMpvxPFW924", "vprintf", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "pDBDcY6uLSA", "vfprintf", hle_libc_stdio_zero_stub);

    /* C11 & Dinkumware Synchronization & TSS */
    bbios_hle_register_nid("libc", "KQCWjm62esk", "mtx_init", hle_libc_mtx_init);
    bbios_hle_register_nid("libc", "hgWDAVkro3M", "mtx_lock", hle_libc_mtx_lock);
    bbios_hle_register_nid("libc", "Z3FmnV+X+K0", "mtx_trylock", hle_libc_mtx_trylock);
    bbios_hle_register_nid("libc", "hh4n-V1OuGs", "mtx_unlock", hle_libc_mtx_unlock);
    bbios_hle_register_nid("libc", "GXrWoBTzVKU", "mtx_destroy", hle_libc_mtx_destroy);

    bbios_hle_register_nid("libc", "YaHc3GS7y7g", "_Mtx_init", hle_libc_mtx_init);
    bbios_hle_register_nid("libc", "iS4aWbUonl0", "_Mtx_lock", hle_libc_mtx_lock);
    bbios_hle_register_nid("libc", "k6pGNMwJB08", "_Mtx_trylock", hle_libc_mtx_trylock);
    bbios_hle_register_nid("libc", "gTuXQwP9rrs", "_Mtx_unlock", hle_libc_mtx_unlock);
    bbios_hle_register_nid("libc", "5Lf51jvohTQ", "_Mtx_destroy", hle_libc_mtx_destroy);

    bbios_hle_register_nid("libc", "neY--811JYU", "cnd_init", hle_libc_cnd_init);
    bbios_hle_register_nid("libc", "YfhdpsqLFj8", "cnd_wait", hle_libc_cnd_wait);
    bbios_hle_register_nid("libc", "cd2xrdsP5Ms", "cnd_signal", hle_libc_cnd_signal);
    bbios_hle_register_nid("libc", "zd34skcUFpU", "cnd_broadcast", hle_libc_cnd_broadcast);
    bbios_hle_register_nid("libc", "FeGqtEQgZd8", "cnd_destroy", hle_libc_cnd_destroy);

    bbios_hle_register_nid("libc", "SreZybSRWpU", "_Cnd_init", hle_libc_cnd_init);
    bbios_hle_register_nid("libc", "vEaqE-7IZYc", "_Cnd_wait", hle_libc_cnd_wait);
    bbios_hle_register_nid("libc", "0uuqgRz9qfo", "_Cnd_signal", hle_libc_cnd_signal);
    bbios_hle_register_nid("libc", "VsP3daJgmVA", "_Cnd_broadcast", hle_libc_cnd_broadcast);
    bbios_hle_register_nid("libc", "7yMFgcS8EPA", "_Cnd_destroy", hle_libc_cnd_destroy);

    bbios_hle_register_nid("libc", "Db0smqtUE5c", "tss_create", hle_libc_tss_create);
    bbios_hle_register_nid("libc", "J4gLXilyUjw", "tss_get", hle_libc_tss_get);
    bbios_hle_register_nid("libc", "kLc4zaRp18Y", "tss_set", hle_libc_tss_set);
    bbios_hle_register_nid("libc", "s0DzTI5C6KU", "tss_delete", hle_libc_tss_delete);

    /* XMM0/XMM1 Math */
    bbios_hle_register_nid("libc", "Q+xU11-h0xQ", "sqrtf", hle_math_sqrtf);
    bbios_hle_register_nid("libc", "MXRNWnosNlM", "sqrt", hle_math_sqrt);
    bbios_hle_register_nid("libc", "fmT2cjPoWBs", "fabsf", hle_math_fabsf);
    bbios_hle_register_nid("libc", "388LcMWHRCA", "fabs", hle_math_fabs);
    bbios_hle_register_nid("libc", "mKhVDmYciWA", "floorf", hle_math_floorf);
    bbios_hle_register_nid("libc", "mpcTgMzhUY8", "floor", hle_math_floor);
    bbios_hle_register_nid("libc", "GAUuLKGhsCw", "ceilf", hle_math_ceilf);
    bbios_hle_register_nid("libc", "gacfOmO8hNs", "ceil", hle_math_ceil);
    bbios_hle_register_nid("libc", "Q4rRL34CEeE", "sinf", hle_math_sinf);
    bbios_hle_register_nid("libc", "-P6FNMzk2Kc", "cosf", hle_math_cosf);
    bbios_hle_register_nid("libc", "H8ya2H00jbI", "sin", hle_math_sin);
    bbios_hle_register_nid("libc", "2WE3BTYVwKM", "cos", hle_math_cos);
    bbios_hle_register_nid("libc", "cCXjU72Z0Ow", "_Sin", hle_math_dinkum_sin);
    bbios_hle_register_nid("libc", "ZtjspkJQ+vw", "_FSin", hle_math_dinkum_fsin);
    bbios_hle_register_nid("libc", "jjjRS7l1MPM", "_FLog", hle_math_dinkum_flog);
    bbios_hle_register_nid("libc", "zXCi78bYrEI", "_Log", hle_math_dinkum_log);
    bbios_hle_register_nid("libc", "kn0yiYeExgA", "ldexpf", hle_math_ldexpf);
    bbios_hle_register_nid("libc", "JrwFIMzKNr0", "ldexp", hle_math_ldexp);
    bbios_hle_register_nid("libc", "3+UPM-9E6xY", "modff", hle_math_modff);
    bbios_hle_register_nid("libc", "0WMHDb5Dt94", "modf", hle_math_modf);
    bbios_hle_register_nid("libc", "SAd0Z3wKwLA", "tanhf", hle_math_tanhf);
    bbios_hle_register_nid("libc", "PdnFCFqKGqA", "_FCosh", hle_math_dinkum_fcosh);
    bbios_hle_register_nid("libc", "O4L+0oCN9zA", "_FSinh", hle_math_dinkum_fsinh);
    bbios_hle_register_nid("libc", "ZE6RNL+eLbk", "tanf", hle_math_tanf);
    bbios_hle_register_nid("libc", "T7uyNqP7vQA", "tan", hle_math_tan);
    bbios_hle_register_nid("libc", "QI-x0SL8jhw", "acosf", hle_math_acosf);
    bbios_hle_register_nid("libc", "JBcgYuW8lPU", "acos", hle_math_acos);
    bbios_hle_register_nid("libc", "GZWjF-YIFFk", "asinf", hle_math_asinf);
    bbios_hle_register_nid("libc", "7Ly52zaL44Q", "asin", hle_math_asin);
    bbios_hle_register_nid("libc", "weDug8QD-lE", "atanf", hle_math_atanf);
    bbios_hle_register_nid("libc", "OXmauLdQ8kY", "atan", hle_math_atan);
    bbios_hle_register_nid("libc", "EH-x713A99c", "atan2f", hle_math_atan2f);
    bbios_hle_register_nid("libc", "HUbZmOnT-Dg", "atan2", hle_math_atan2);
    bbios_hle_register_nid("libc", "8zsu04XNsZ4", "expf", hle_math_expf);
    bbios_hle_register_nid("libc", "NVadfnzQhHQ", "exp", hle_math_exp);
    bbios_hle_register_nid("libc", "wuAQt-j+p4o", "exp2f", hle_math_exp2f);
    bbios_hle_register_nid("libc", "dnaeGXbjP6E", "exp2", hle_math_exp2);
    bbios_hle_register_nid("libc", "1D0H2KNjshE", "powf", hle_math_powf);
    bbios_hle_register_nid("libc", "9LCjpWyQ5Zc", "pow", hle_math_pow);
    bbios_hle_register_nid("libc", "88Vv-AzHVj8", "fmodf", hle_math_fmodf);
    bbios_hle_register_nid("libc", "pKwslsMUmSk", "fmod", hle_math_fmod);

    /* Dinkumware Ctype / Locale / Syslock / C++ Stream Init */
    bbios_hle_register_nid("libc", "sUP1hBaouOw", "_Getpctype", hle_libc_Getpctype);
    bbios_hle_register_nid("libc", "1uJgoVq3bQU", "_Getptolower", hle_libc_Getptolower);
    bbios_hle_register_nid("libc", "rcQCUr0EaRU", "_Getptoupper", hle_libc_Getptoupper);
    bbios_hle_register_nid("libc", "kALvdgEv5ME", "_Locksyslock", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "9nf8joUTSaQ", "_Unlocksyslock", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "sqWytnhYdEg", "_ZNSt8ios_base4InitC1Ev", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "-Bl9-SZ2noc", "_ZNSt6_WinitC1Ev", hle_libc_stdio_zero_stub);
    bbios_hle_register_nid("libc", "RIa6GnWp+iU", "strerror", hle_libc_strerror);
    bbios_hle_register_nid("libc", "PDX01ziUz+4", "_ZSt13_Syserror_mapi", hle_libc_strerror);
    bbios_hle_register_nid("libc", "gfP0im5Z3g0", "ldiv", hle_libc_ldiv);
}
