#ifndef BBIOS_ORBIS_HLE_INTERNAL_H
#define BBIOS_ORBIS_HLE_INTERNAL_H

#include "bbios/bbios_hle.h"
#include "bbios/bbios_memory.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Module registration & lifecycle hooks invoked by bbios_hle_init() */
void bbios_darwin_sync_reset(void);
void bbios_register_darwin_sync_nids(void);

void bbios_libkernel_reset(void);
void bbios_register_libkernel_nids(void);

void bbios_fios2_reset(void);
void bbios_register_fios2_nids(void);

void bbios_subsystems_reset(void);
void bbios_register_subsystem_nids(void);

void bbios_libc_reset(void);
void bbios_register_libc_nids(void);

void bbios_relocator_reset(void);

/* Extended NID resolution reporting whether a new auto-stub was synthesized */
uint64_t bbios_hle_resolve_or_stub_nid_ex(
    const char *module_name,
    const char *nid,
    bool       *out_was_auto_stubbed
);

/* Active guest callback runners */
bbios_guest_thread_runner_fn_t bbios_hle_get_guest_thread_runner(void);
bbios_guest_compar_runner_fn_t bbios_hle_get_guest_compar_runner(void);

/* Shared monotonic microsecond clock from libkernel */
uint64_t bbios_orbis_monotonic_usec(void);

/* Shared synchronization thunks from darwin_sync_kqueue.c reused by C11/Dinkumware libc mtx/cnd */
uint64_t bbios_thunk_scePthreadMutexInit(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadMutexDestroy(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadMutexLock(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadMutexTrylock(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadMutexUnlock(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);

uint64_t bbios_thunk_scePthreadCondInit(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadCondDestroy(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadCondWait(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadCondSignal(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);
uint64_t bbios_thunk_scePthreadCondBroadcast(uint64_t rdi, uint64_t rsi, uint64_t rdx, uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_ORBIS_HLE_INTERNAL_H */
