# Bloodborne iOS Port (`bloodborne-ios`) — 100% AOT Estático (Sem JIT)

Port de engenharia de *Bloodborne* (CUSA03173 v1.09) baseado na arquitetura da release **[`Supermedo/bloodborne_pc` (`windows-v1.9.8.6`)](https://github.com/Supermedo/bloodborne_pc/releases/tag/windows-v1.9.8.6)**, projetado para rodar via **Recompilação Estática Ahead-of-Time (AOT)** em **iOS / iPadOS (ARM64)** e calibrado para o **iPhone Air (Apple A19 Pro — 12 GB LPDDR5X, tela 2736×1260 ProMotion 120Hz)**.

> **Aviso Legal:** Este repositório **não distribui código proprietário, executáveis ou assets** de *Bloodborne*. Toda tradução estática AOT ocorre localmente sobre o seu próprio dump desencriptado (`eboot.bin` v1.09).

---

## 1. Arquitetura 100% Sem JIT (Compatível com `W^X` da Apple)

Diferente do Windows (`x86-64` nativo) ou macOS (Rosetta 2), o iOS roda exclusivamente em **ARM64** e proíbe páginas graváveis e executáveis (`MAP_JIT`) no sideload padrão. Este projeto resolve todas as camadas sem depender de StikJIT, VPN de depuração ou jailbreak:

| Subsistema | Implementação no `bloodborne-ios` |
| :--- | :--- |
| **1. Recompilador Estático (`tools/bbrecomp/`)** | Desempacota o contêiner **PS4 FSELF** v1.09, extrai as **163.611 funções** catalogadas em `.eh_frame_hdr` + `CALL rel32`, decodifica os **701 NIDs Orbis** em `PT_SCE_DYNLIBDATA` e traduz `x86-64` (incluindo `SSE`/`AVX` VEX, `RIP-relative` e `FS:` TLS) para shards C17 compilados nativamente pelo Clang em ARM64. |
| **2. Runtime CPU + Fallback Zero-JIT (`src/cpu/`)** | Despachante AOT com cache hash `O(1)` por thread + busca binária `O(log N)` (`aot_dispatcher.c`) apoiado por um **Interpretador Fallback `x86-64` puro em C17** (`x64_zerojit_interp.c`) 100% `W^X`-safe para instruções dinâmicas residuais. |
| **3. Sistema Orbis HLE & Memória 12 GB (`src/platform/`, `src/hle/`)** | Loader FSELF `W^X`-safe alinhado a páginas de **16 KiB** do Apple Silicon (`ios_memory_mach.c`), detecção do perfil de **12 GB RAM do iPhone Air** (alocando **5,0 GiB Direct + 1,0 GiB Flexible** sem throttling), filas `kqueue` (`darwin_sync_kqueue.c`) e **94 NIDs Orbis** registrados (`libkernel`, `libSceFios2`, `libScePad`, `libSceSaveData`, `libSceAudioOut`, etc.). |
| **4. Gráficos MoltenVK + MetalFX (`src/gpu/`)** | Superfície `VK_EXT_metal_surface` + `CAMetalLayer` ProMotion 120Hz (`40 FPS` divisor exato `120Hz/3` para envelope térmico fino do iPhone Air), upscaler **`MTLFXTemporalScaler`** com jitter Halton(2,3) e patcher SPIR-V/NEON (`v1986_shader_fixes.cpp` + `scripts/patch_upstream_gpu.py`) preservando os fixes de NaN/Inf pós-Vicar Amelia da `windows-v1.9.8.6`. |
| **5. App iOS & Controles (`ios-app/`)** | Launcher SwiftUI com diagnóstico FSELF v1.09, presets ProMotion do iPhone Air, **dois analógicos virtuais (`L3`/`R3` Lock-On)** + suporte nativo a controles Bluetooth DualSense/MFi (`GCController`). |

---

## 2. Métricas Extraídas do `eboot.bin` Real (v1.09)

- **Formato:** `FSELF_ELF64` desencriptado (`84,77 MiB` código/rodata + `5,96 MiB` data/BSS + `1.872 bytes` `PT_TLS` por thread).
- **Catálogo de Funções (`.eh_frame_hdr` + `CALL rel32`):** **163.611 funções** (`_start` em `0xA0`, `_init` em `0x20`, `main` em `0x1E4A6C0`).
- **Importações Dinâmicas (`PT_SCE_DYNLIBDATA`):** **701 símbolos NID** distribuídos em **38 módulos Orbis**.
- **Cobertura AOT nos Shards de Entrada (`build/aot_preview/`):** **99,50%** das instruções traduzidas diretamente para C17 nativo (`_start`, `_init` e `main` 100% nativos), compilando com zero avisos em `clang --target=arm64-apple-ios17.0 -Werror -fno-fast-math`.

---

## 3. Como Gerar os Shards AOT e Compilar o `.ipa` (a partir do Windows)

### Passo 1 — Gerar os Shards C17 AOT do seu `eboot.bin`
```powershell
# Gera shards C17 estáticos em generated/aot/ a partir do seu eboot.bin local
python -m tools.bbrecomp.cli --eboot external/local_dump/eboot.bin --out-dir generated/aot --max-funcs 2000
```
*(Aumente `--max-funcs` ou omita o limite conforme desejar expandir os lotes compilados estaticamente no binário).*

### Passo 2 — Rodar a Suíte Completa de Testes e Verificação Mach-O ARM64
```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

### Passo 3 — Compilar o `.ipa` (Codemagic.io ou Mac/Xcode local)

#### Opção A — Build limpa via Codemagic.io (sem shards AOT no Git)
1. O workflow [`codemagic.yaml`](codemagic.yaml) dispara na branch `alpha/ios-diagnostic`, roda a suíte de testes unitários e gera `Bloodborne-iOS-alpha-unsigned.ipa` (com `BBIOS_NO_AOT_SHARDS=1`, 100% livre de arquivos derivados do jogo).
2. Baixe e instale o `.ipa` no iPhone.

#### Opção B — Build local com AOT no Mac / VM macOS (máxima velocidade)
1. Gere os shards C17 localmente com `tools/bbrecomp/cli.py` em `generated/aot/` e ajuste `BBIOS_NO_AOT_SHARDS=1` para `BBIOS_HAS_AOT_SHARDS=1` no `project.yml` local (nunca faça commit de `generated/aot/`).
2. No Terminal do Mac/VM, dentro da pasta do projeto:
   ```bash
   xcodegen generate
   xcodebuild -project BloodborneiOS.xcodeproj -scheme BloodborneiOS \
     -configuration Release -sdk iphoneos -arch arm64 \
     -derivedDataPath build-aot CODE_SIGN_IDENTITY="" \
     CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO build
   rm -rf Payload Bloodborne-iOS-AOT.ipa
   mkdir -p Payload
   cp -R build-aot/Build/Products/Release-iphoneos/BloodborneiOS.app Payload/
   zip -qr Bloodborne-iOS-AOT.ipa Payload
   ```

#### Opção C — Caminho B (GPU completa `libbbgpu_ios.a` + MoltenVK)
Para compilar com o backend completo de tradução GNM → SPIR-V → MoltenVK/Metal em um Mac ou VM macOS:
1. Baixe as dependências iOS (Vulkan-Headers, MoltenVK.xcframework, fmt, miniz, Zydis, sirit) e compile `libbbgpu_ios.a`:
   ```bash
   ./scripts/setup_ios_moltenvk.sh
   ```
2. Gere o projeto Xcode usando a spec do Caminho B e compile normalmente:
   ```bash
   xcodegen generate --spec project_bbgpu_ios.yml
   xcodebuild -project BloodborneiOS.xcodeproj -scheme BloodborneiOS \
     -configuration Release -sdk iphoneos -arch arm64 \
     -derivedDataPath build-bbgpu CODE_SIGN_IDENTITY="" \
     CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO build
   ```
   *(Por padrão `project_bbgpu_ios.yml` define `BBIOS_NO_AOT_SHARDS=1`; troque localmente para `BBIOS_HAS_AOT_SHARDS=1` se tiver shards gerados em `generated/aot/`).*

### Passo 4 — Preparar os Arquivos no iPhone
1. Em **Arquivos › No Meu iPhone › Bloodborne iOS**, copie a pasta `games` inteira (preservando `eboot.bin`, `sce_sys/param.sfo` e `dvdroot_ps4/`).
2. Gere o cache externo de shaders Metal localmente a partir do seu cache SPIR-V v16:
   ```powershell
   python tools/boot_runner/prepare_metal_compute_cache.py <pasta_cache_spv> DiagnosticoMetal
   ```
   E copie a pasta `DiagnosticoMetal` (`Compute/` e `Graphics/`) para **Arquivos › No Meu iPhone › Bloodborne iOS**.
3. Abra o app, toque em **JOGAR** e acompanhe o progresso no overlay de log ao vivo ou compartilhe o `Diagnostico.log`.
