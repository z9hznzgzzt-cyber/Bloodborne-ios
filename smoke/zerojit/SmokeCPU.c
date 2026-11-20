#include "SmokeCPU.h"
#include "bbios/bbios_cpu.h"
#include "bbios/bbios_hle.h"
#include "synthetic_fixture.h"

#include <string.h>

bool bbios_hle_try_dispatch(bbios_x64_context_t *context) {
    (void)context;
    return false;
}

int smoke_run_cpu(unsigned long long *answer, unsigned long long *fallbacks) {
    uint8_t guest[256] = {0};
    uint64_t stack[16] = {0};
    bbios_x64_context_t context;
    bbios_aot_telemetry_t telemetry;
    memcpy(guest + SMOKE_ENTRY_RVA, smoke_guest_code, sizeof(smoke_guest_code));

    if (bbios_cpu_init(false) != BBIOS_EXEC_AOT_OR_INTERP) return 1;
    bbios_cpu_reset_context(&context, guest, (uint64_t)(uintptr_t)&stack[15], 0);
    context.rip = (uint64_t)(uintptr_t)(guest + SMOKE_ENTRY_RVA);
    if (bbios_cpu_step_or_run(&context, 32) != BBIOS_STEP_OK || context.rip != 0 ||
        context.rsp != (uint64_t)(uintptr_t)(stack + 16)) return 2;

    bbios_cpu_get_telemetry(&telemetry);
    *answer = context.rax;
    *fallbacks = telemetry.interp_fallback_insts;
    if (context.rax != 42 || (context.rflags & BBIOS_RFLAG_DF) == 0) return 3;
    if (telemetry.aot_registered_funcs != 1 || telemetry.aot_direct_dispatches != 1 ||
        telemetry.interp_fallback_insts != 3 || telemetry.hle_trampoline_calls != 0) return 4;
    return 0;
}
