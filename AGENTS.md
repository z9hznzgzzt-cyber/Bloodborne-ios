# Bloodborne-iOS

Projeto para executar *Bloodborne* PS4 v1.09 (`CUSA03173`) no iOS (Apple A19 Pro / Apple Silicon, iOS 17+) com **100% Zero-JIT / W^X** e `-fno-fast-math`, usando arquivos do jogo fornecidos localmente pelo usuário.

## Estado Atual (Branch `alpha/ios-diagnostic` — Build 2007)

- **Repositório único**: `C:\Bloodborne\Bloodborne-iOS` conectado a `https://github.com/z9hznzgzzt-cyber/Bloodborne-ios.git` (branch `alpha/ios-diagnostic`).
- **Arquitetura GPU única — Caminho B (`libbbgpu_ios.a` + `MoltenVK.xcframework`)**:
  - Provisionamento automatizado via `scripts/setup_ios_moltenvk.sh` (Vulkan-Headers, `MoltenVK.xcframework` estático com `embed: false`, `fmt`, `miniz`, `Zydis`, `sirit`) e compilação de `libbbgpu_ios.a` (`bbgpu_ios_window_shim.mm`, `bbgpu_ios_runtime_bridge.cpp`, `bbgpu_ios_stubs.cpp`).
  - Spec XcodeGen dedicada em `project_bbgpu_ios.yml` (`BBIOS_HAS_BBGPU_MOLTENVK=1`, `BBIOS_NO_AOT_SHARDS=1` por padrão, `VK_USE_PLATFORM_METAL_EXT=1`), enquanto `project.yml` compila o build diagnóstico leve sem `libbbgpu_ios.a`.
  - GPU manual antiga (`metal_compute_queue.mm`, mini-rasterizador `DiagnosticoMetal`, `prepare_metal_compute_cache.py`) removida do projeto.
- **HLE & Sync**: `pthread_cond_timedwait` (`abstime` corrigido), `EVFILT_USER` preservando `udata`, `SaveData` (`mount_status` em `+0x18`), `CommonDialog`/`MsgDialog`/`SaveDataDialog`, resolução case-insensitive no APFS e telemetria completa no `Diagnostico.log` (timestamp monotônico, thread ID, auto-stubs, `sceKernelOpen`, `FIOS2` e heartbeat de RVA).
- **UI do App (`ios-app/Sources/BloodborneApp.swift`)**: launcher enxuto com botão **JOGAR**, verificação de dump (`GameDumpValidator`), ciclo de vida Metal (`dismantleUIView` → `bbios_gpu_shutdown()`) e overlay ao vivo (`LiveBootLogOverlayView`) lendo os últimos 24 KiB do `Diagnostico.log` em background (`Task.detached(priority: .utility)`).

## Validação e Builds

- **Testes unitários** (49 testes):
  ```powershell
  python -B -m unittest discover -s tests -p "test_*.py" -q
  ```
- **CI sem AOT (Codemagic.io)**: [`codemagic.yaml`](codemagic.yaml) compila `alpha/ios-diagnostic` em `mac_mini_m2` e valida que nenhum dump/shard/shader (`*.metal`, `*.spv`, `*.pkg`, `*.tiled`, `Diagnostico.log`, etc.) entre no `.ipa`.
- **Build local com AOT (Mac / VM macOS)**: gerar shards localmente com `tools/bbrecomp/cli.py`, ativar `BBIOS_HAS_AOT_SHARDS=1` localmente no `project.yml` (ou `project_bbgpu_ios.yml` no Path B) e compilar via `xcodegen generate` + `xcodebuild`.

## Regras de Higiene
- **Nunca** commitar nem embutir no `.ipa` público: `eboot.bin`, `games/`, `dvdroot_ps4/`, `DiagnosticoMetal/`, `external/`, `build/` ou `generated/aot/aot_shard_*.c`.
- **Zero sinais falsos, zero flips falsos, zero pixels falsos**; manter 100% Zero-JIT / W^X e `-fno-fast-math`.
