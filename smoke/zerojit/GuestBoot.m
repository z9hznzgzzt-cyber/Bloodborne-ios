#import "GuestBoot.h"
#import "bbios/bbios_cpu.h"
#import "bbios/bbios_hle.h"
#import "bbios/bbios_memory.h"

static int CompareGuestElements(bbios_x64_context_t *parent, uint64_t target,
                                uint64_t first, uint64_t second) {
    bbios_x64_context_t child = *parent;
    child.rsp = (parent->rsp - 256ULL) & ~0xFULL;
    child.rdi = first;
    child.rsi = second;
    child.trap_reason = BBIOS_TRAP_NONE;
    bbios_aot_indirect_call(&child, target, 0x00007FFFDEAD0000ULL);
    if (child.trap_reason != BBIOS_TRAP_NONE) {
        parent->trap_reason = child.trap_reason;
    }
    return (int)(int32_t)child.rax;
}

void RunGuestBoot(NSURL *gameRoot, void (^report)(NSString *)) {
    NSURL *binary = [gameRoot URLByAppendingPathComponent:@"eboot.bin" isDirectory:NO];
    report(@"Boot | reservando memória Orbis");
    if (bbios_memory_init(BBIOS_DIRECT_MEM_12GB_BYTES, BBIOS_FLEX_MEM_12GB_BYTES) != 0) {
        report(@"Boot interrompido | falha ao reservar memória Orbis");
        return;
    }

    uint8_t *image = NULL;
    uint64_t entry = 0;
    uint64_t stack = 0, args = 0;
    bbios_reloc_stats_t relocations = {0};
    bbios_x64_context_t cpu;
    bbios_trap_info_t trap = {0};
    bbios_aot_telemetry_t telemetry;
    int status = BBIOS_STEP_OK;
    CFAbsoluteTime deadline = 0;
    size_t blocks = 0;
    const size_t budget = 5000000;

    bbios_hle_init(gameRoot.fileSystemRepresentation);
    bbios_hle_set_guest_compar_runner(CompareGuestElements);
    status = bbios_load_fself_or_elf_eboot(binary.fileSystemRepresentation, &image, &entry);
    if (status != BBIOS_LOAD_OK) {
        report([NSString stringWithFormat:@"Boot interrompido | carregador: %d", status]);
        goto cleanup;
    }
    report(@"Boot | executável carregado");

    if (bbios_relocate_loaded_eboot(binary.fileSystemRepresentation, &relocations) != 0) {
        report(@"Boot interrompido | falha nas relocações");
        goto cleanup;
    }
    report([NSString stringWithFormat:@"Boot | RELA=%u | PLT=%u | imports provisórios=%u",
            relocations.rela_applied, relocations.jmprel_bound, relocations.auto_stubbed_nids]);

    if (bbios_prepare_orbis_entry_stack(&stack, &args) != 0) {
        report(@"Boot interrompido | falha ao preparar a pilha");
        goto cleanup;
    }
    bbios_cpu_init(false);
    bbios_cpu_clear_trap_info();
    bbios_cpu_reset_context(&cpu, image, stack, bbios_get_initial_tls_base());
    cpu.rip = entry;
    cpu.rdi = args;
    bbios_cpu_get_telemetry(&telemetry);
    report([NSString stringWithFormat:@"Boot | entrando no executável | RVA=0x%llx | AOT=%llu",
            (unsigned long long)(entry - (uintptr_t)image),
            (unsigned long long)telemetry.aot_registered_funcs]);

    deadline = CFAbsoluteTimeGetCurrent() + 12.0;
    while (blocks < budget && CFAbsoluteTimeGetCurrent() < deadline) {
        status = bbios_cpu_step_or_run(&cpu, 1000);
        if (status != BBIOS_STEP_OK || cpu.rip == 0 || bbios_hle_reached_video_or_gnm()) break;
        blocks += 1000;
    }
    bbios_cpu_get_telemetry(&telemetry);
    if (status != BBIOS_STEP_OK) {
        bbios_cpu_get_last_trap_info(&trap);
        report([NSString stringWithFormat:@"Boot interrompido | CPU=%d | trap=%u | RVA=0x%llx",
                status, cpu.trap_reason, (unsigned long long)trap.trap_rva]);
    } else if (bbios_hle_reached_video_or_gnm()) {
        report(@"Boot | chamada de vídeo ou GPU alcançada");
    } else if (cpu.rip == 0) {
        report(@"Boot | execução encerrou antes da inicialização gráfica");
    } else {
        report([NSString stringWithFormat:@"Boot | limite do teste atingido | RIP=0x%llx",
                (unsigned long long)cpu.rip]);
    }
    report([NSString stringWithFormat:@"Boot | instruções interpretadas=%llu | chamadas HLE=%llu",
            (unsigned long long)telemetry.interp_fallback_insts,
            (unsigned long long)telemetry.hle_trampoline_calls]);

cleanup:
    bbios_hle_set_guest_compar_runner(NULL);
    if (stack != 0) bbios_release_orbis_entry_stack();
    if (image != NULL) bbios_unload_eboot_image();
    bbios_memory_shutdown();
}
