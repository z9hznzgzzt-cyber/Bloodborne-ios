/*
 * Bloodborne-iOS — Runtime & HLE Bridge for libbbgpu_ios.a (Caminho B / Path B).
 *
 * Replaces external/bloodborne_pc/gpu/shim/bbgpu.cpp on iOS ARM64:
 *  - Implements the runtime_memory_* and runtime_process_time_* C hooks expected by
 *    shadPS4 video_core, bridging directly to Bloodborne-iOS's memory & clock layer.
 *  - Initializes shadPS4's GnmDriver, VideoOut, Liverpool command processor and
 *    MoltenVK Presenter on top of our CAMetalLayer (via bbgpu_ios_window_shim.mm).
 *  - Exposes C entry points declared in include/bbios/bbgpu_ios_bridge.h.
 */

#include "bbios/bbgpu_ios_bridge.h"

#if defined(BBIOS_HAS_BBGPU_MOLTENVK)

#include "bbgpu.h"
#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_memory.h"
#include "bbport_settings.h"
#include "common/elf_info.h"
#include "common/logging/log.h"
#include "common/rdtsc.h"
#include "common/thread.h"
#include "core/libraries/gnmdriver/gnmdriver.h"
#include "core/libraries/kernel/orbis_error.h"
#include "core/libraries/libs.h"
#include "core/memory.h"
#include "core/signals.h"
#include "sdl_window.h"
#include "video_core/amdgpu/liverpool.h"
#include "video_core/renderdoc.h"
#include "video_core/renderer_vulkan/vk_rasterizer.h"

#include <algorithm>
#include <atomic>
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

Frontend::WindowSDL *g_window = nullptr;

extern std::unique_ptr<AmdGpu::Liverpool> liverpool;

namespace Libraries::VideoOut {
void RegisterLib(Core::Loader::SymbolsResolver *sym);
} // namespace Libraries::VideoOut

namespace Libraries::Kernel {
void RegisterEventQueue(Core::Loader::SymbolsResolver *sym);
} // namespace Libraries::Kernel

namespace {

struct RegisteredSymbol {
    std::string nid;
    std::string library;
    std::string module;
    u64 address;
};

std::mutex g_bbgpu_mutex;
std::vector<RegisteredSymbol> g_symbols;
std::atomic<bool> g_bbgpu_active{false};
u32 g_sdk_version = 0x02000001u;

uint64_t monotonic_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

} // namespace

/* ---- C runtime hooks expected by shadPS4 video_core / shim ---- */
extern "C" {

int runtime_memory_is_mapped(uintptr_t address, uint64_t size) {
    if (address == 0 || size == 0) {
        return 0;
    }
    return bbios_mem_is_mapped(static_cast<uint64_t>(address), static_cast<size_t>(size)) ? 1 : 0;
}

int runtime_memory_write_backing(uintptr_t address, const void *data, uint64_t size) {
    if (!address || !data || size == 0) {
        return 0;
    }
    if (!bbios_mem_is_mapped(static_cast<uint64_t>(address), static_cast<size_t>(size))) {
        return 0;
    }
    std::memcpy(reinterpret_cast<void *>(address), data, static_cast<size_t>(size));
    return 1;
}

void runtime_memory_read_backing(uintptr_t address, void *data, uint64_t size) {
    if (!address || !data || size == 0) {
        return;
    }
    if (bbios_mem_is_mapped(static_cast<uint64_t>(address), static_cast<size_t>(size))) {
        std::memcpy(data, reinterpret_cast<const void *>(address), static_cast<size_t>(size));
    } else {
        std::memset(data, 0, static_cast<size_t>(size));
    }
}

uint64_t runtime_memory_clamp(uintptr_t address, uint64_t size) {
    if (!address || size == 0) {
        return 0;
    }
    return bbios_mem_is_mapped(static_cast<uint64_t>(address), static_cast<size_t>(size)) ? size : 0;
}

int runtime_memory_region(uintptr_t address, uintptr_t *start, uintptr_t *end, int *mapped) {
    const int is_mapped =
        bbios_mem_is_mapped(static_cast<uint64_t>(address), 4096u) ? 1 : 0;
    if (start) {
        *start = address & ~uintptr_t(0xFFF);
    }
    if (end) {
        *end = (address & ~uintptr_t(0xFFF)) + 4096u;
    }
    if (mapped) {
        *mapped = is_mapped;
    }
    return 1;
}

void runtime_memory_gpu_protect(uintptr_t, uint64_t, int, int) {
    /* iOS Zero-JIT / W^X: GPU page-fault write tracking is handled via explicit invalidation. */
}

typedef void (*RuntimeGpuRange)(uintptr_t address, uint64_t size);
void runtime_memory_set_gpu_hooks(RuntimeGpuRange, RuntimeGpuRange, RuntimeGpuRange) {}

uint64_t runtime_process_time_us(void) { return monotonic_ns() / 1000ULL; }
uint64_t runtime_process_time_counter(void) { return monotonic_ns(); }
uint64_t runtime_tsc_frequency(void) { return 1'000'000'000ULL; }
int32_t *runtime_errno(void) { return &errno; }

} // extern "C"

namespace Core::Loader {
void SymbolsResolver::AddSymbol(const char *nid, const char *library, const char *module,
                                SymbolType, u64 address) {
    g_symbols.push_back({nid ? nid : "", library ? library : "", module ? module : "", address});
}
} // namespace Core::Loader

namespace Core {

class Emulator {
public:
    static void FillElfInfo(const BbGpuConfig &config) {
        auto &info = Common::ElfInfo::Instance();
        info.initialized = true;
        info.game_serial = config.serial ? config.serial : "CUSA03173";
        info.title = config.title ? config.title : "Bloodborne";
        info.sdk_ver = config.sdk_version;
        info.psf_attributes.raw = config.psf_attributes;
    }
};

void MemoryManager::SetRasterizer(Vulkan::Rasterizer *rasterizer_) {
    rasterizer = rasterizer_;
}
void MemoryManager::InvalidateMemory(VAddr address, u64 size) {
    if (rasterizer) {
        rasterizer->InvalidateMemory(address, size);
    }
}
bool MemoryManager::IsValidMapping(VAddr virtual_addr, u64 size) {
    return runtime_memory_is_mapped(virtual_addr, size) != 0;
}
u64 MemoryManager::ClampRangeSize(VAddr virtual_addr, u64 size) {
    return runtime_memory_clamp(virtual_addr, size);
}
void MemoryManager::CopySparseMemory(VAddr source, u8 *dest, u64 size) {
    runtime_memory_read_backing(source, dest, size);
}
bool MemoryManager::TryWriteBacking(void *address, const void *data, u64 size) {
    return runtime_memory_write_backing(reinterpret_cast<uintptr_t>(address), data, size) != 0;
}
void AddressSpace::Protect(VAddr, u64, MemoryPermission) {}
boost::icl::interval_set<VAddr> AddressSpace::GetUsableRegions() {
    boost::icl::interval_set<VAddr> set;
    set += boost::icl::interval<VAddr>::right_open(0x000100000000ULL, 0x00FC00000000ULL);
    return set;
}

} // namespace Core

namespace Libraries::Kernel {
u64 PS4_SYSV_ABI sceKernelGetTscFrequency() { return runtime_tsc_frequency(); }
u64 PS4_SYSV_ABI sceKernelReadTsc() { return Common::FencedRDTSC(); }
u64 PS4_SYSV_ABI sceKernelGetProcessTime() { return runtime_process_time_us(); }
u64 PS4_SYSV_ABI sceKernelGetProcessTimeCounter() { return runtime_process_time_counter(); }
u64 PS4_SYSV_ABI sceKernelGetProcessTimeCounterFrequency() { return 1'000'000'000ULL; }
s32 PS4_SYSV_ABI sceKernelIsNeoMode() { return 0; }
s32 PS4_SYSV_ABI sceKernelGetCompiledSdkVersion(s32 *ver) {
    if (!ver) return ORBIS_KERNEL_ERROR_EINVAL;
    *ver = static_cast<s32>(g_sdk_version);
    return ORBIS_OK;
}
s32 PS4_SYSV_ABI sceKernelUsleep(u32 microseconds) {
    std::this_thread::sleep_for(std::chrono::microseconds(microseconds));
    return ORBIS_OK;
}
int *PS4_SYSV_ABI __Error() { return runtime_errno(); }

boost::asio::io_context io_context;
static std::mutex m_asio_req;
static std::condition_variable_any cv_asio_req;
static std::atomic<u32> asio_requests{0};
static std::jthread service_thread;

void KernelSignalRequest() {
    std::unique_lock lock{m_asio_req};
    ++asio_requests;
    cv_asio_req.notify_one();
}

static void KernelServiceThread(std::stop_token stoken) {
    Common::SetCurrentThreadName("bb:kernel_service");
    while (!stoken.stop_requested()) {
        {
            std::unique_lock lock{m_asio_req};
            Common::CondvarWait(cv_asio_req, lock, stoken, [] { return asio_requests.load() != 0; });
        }
        if (stoken.stop_requested()) {
            break;
        }
        io_context.run();
        io_context.restart();
        asio_requests.store(0);
    }
}

void StartKernelService() {
    if (!service_thread.joinable()) {
        service_thread = std::jthread{KernelServiceThread};
    }
}

static void StopKernelService() {
    if (service_thread.joinable()) {
        service_thread.request_stop();
        io_context.stop();
        cv_asio_req.notify_all();
        service_thread.join();
        io_context.restart();
        asio_requests.store(0);
    }
}
} // namespace Libraries::Kernel

namespace VideoCore {
void LoadRenderDoc() {}
void StartCapture() {}
void EndCapture() {}
void TriggerCapture() {}
void SetOutputDir(const std::filesystem::path &, const std::string &) {}
bool IsRenderDocLoaded() { return false; }
void RequestScreenshot(ScreenshotRequest) {}
u32 ConsumeGameOnlyScreenshotRequests() { return 0; }
u32 ConsumeWithOverlaysScreenshotRequests() { return 0; }
ScreenshotRequests ConsumeScreenshotRequests() { return {}; }
} // namespace VideoCore

extern "C" int bbios_bbgpu_ios_init(void *ca_metal_layer_bridged,
                                    const char *user_dir,
                                    uint32_t width,
                                    uint32_t height,
                                    float contents_scale) {
    std::scoped_lock lock{g_bbgpu_mutex};
    if (g_bbgpu_active.load(std::memory_order_acquire)) {
        return 0;
    }
    if (!ca_metal_layer_bridged) {
        return -1;
    }

    /* Enforce MoltenVK strict IEEE-754 math (no fast-math) for GCN shader accuracy. */
    setenv("MVK_CONFIG_FAST_MATH_ENABLED", "0", 1);
    setenv("MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS", "1", 1);
    if (user_dir && user_dir[0] != '\0') {
        setenv("BB_GPU_USER_DIR", user_dir, 0);
    }

    BbSettings::Load();

    bbios_bbgpu_ios_set_metal_layer(ca_metal_layer_bridged, width, height, contents_scale);

    BbGpuConfig cfg{};
    cfg.title = "Bloodborne";
    cfg.serial = "CUSA03173";
    cfg.user_dir = user_dir;
    cfg.sdk_version = g_sdk_version;
    cfg.psf_attributes = 0;
    cfg.width = static_cast<int32_t>(width > 0 ? width : 1920u);
    cfg.height = static_cast<int32_t>(height > 0 ? height : 1080u);

    Core::Emulator::FillElfInfo(cfg);

    bbios_guest_boot_log("MoltenVK/bbgpu | etapa 1: configurando WindowSDL sobre CAMetalLayer");
    if (!g_window) {
        g_window = new Frontend::WindowSDL(cfg.width, cfg.height, cfg.title);
    }

    Libraries::Kernel::StartKernelService();

    Core::Loader::SymbolsResolver resolver;
    bbios_guest_boot_log("MoltenVK/bbgpu | etapa 2: Libraries::GnmDriver::RegisterLib (Vulkan Instance/Device/Presenter)");
    Libraries::GnmDriver::RegisterLib(&resolver);
    bbios_guest_boot_log("MoltenVK/bbgpu | etapa 3: Libraries::VideoOut::RegisterLib");
    Libraries::VideoOut::RegisterLib(&resolver);
    bbios_guest_boot_log("MoltenVK/bbgpu | etapa 4: Libraries::Kernel::RegisterEventQueue");
    Libraries::Kernel::RegisterEventQueue(&resolver);

    g_bbgpu_active.store(true, std::memory_order_release);
    bbios_guest_boot_log("MoltenVK/bbgpu | initialized shadPS4 video_core + shader_recompiler on CAMetalLayer");
    return 0;
}

extern "C" bool bbios_bbgpu_ios_is_active(void) {
    return g_bbgpu_active.load(std::memory_order_acquire);
}

extern "C" uintptr_t bbios_bbgpu_ios_resolve_nid(const char *scoped_nid) {
    if (!scoped_nid) {
        return 0;
    }
    const char *hash = std::strchr(scoped_nid, '#');
    const size_t length = hash ? static_cast<size_t>(hash - scoped_nid) : std::strlen(scoped_nid);
    for (const auto &sym : g_symbols) {
        if (sym.nid.size() == length && std::memcmp(sym.nid.data(), scoped_nid, length) == 0) {
            return static_cast<uintptr_t>(sym.address);
        }
    }
    return 0;
}

extern "C" int bbios_bbgpu_ios_submit_gnm(uint32_t count,
                                          const void *const *dcb_ptrs,
                                          const uint32_t *dcb_sizes_bytes,
                                          const void *const *ccb_ptrs,
                                          const uint32_t *ccb_sizes_bytes,
                                          bool has_flip,
                                          uint32_t video_handle,
                                          int32_t buffer_index,
                                          uint32_t flip_mode,
                                          int64_t flip_arg) {
    if (!g_bbgpu_active.load(std::memory_order_acquire) || count == 0 || !dcb_ptrs || !dcb_sizes_bytes) {
        return -1;
    }

    u32 dszs[16]{};
    u32 cszs[16]{};
    const u32 n = std::min<u32>(count, 16u);

    s32 rc = 0;
    if (has_flip) {
        u32 *dcbs[16]{};
        u32 *ccbs[16]{};
        for (u32 i = 0; i < n; ++i) {
            dcbs[i] = const_cast<u32 *>(static_cast<const u32 *>(dcb_ptrs[i]));
            dszs[i] = dcb_sizes_bytes[i];
            ccbs[i] = (ccb_ptrs && ccb_ptrs[i])
                          ? const_cast<u32 *>(static_cast<const u32 *>(ccb_ptrs[i]))
                          : nullptr;
            cszs[i] = ccb_sizes_bytes ? ccb_sizes_bytes[i] : 0u;
        }
        rc = Libraries::GnmDriver::sceGnmSubmitAndFlipCommandBuffers(
            n, dcbs, dszs, ccbs, cszs,
            video_handle, static_cast<u32>(buffer_index),
            flip_mode, flip_arg);
    } else {
        const u32 *dcbs[16]{};
        const u32 *ccbs[16]{};
        for (u32 i = 0; i < n; ++i) {
            dcbs[i] = static_cast<const u32 *>(dcb_ptrs[i]);
            dszs[i] = dcb_sizes_bytes[i];
            ccbs[i] = (ccb_ptrs && ccb_ptrs[i]) ? static_cast<const u32 *>(ccb_ptrs[i]) : nullptr;
            cszs[i] = ccb_sizes_bytes ? ccb_sizes_bytes[i] : 0u;
        }
        rc = Libraries::GnmDriver::sceGnmSubmitCommandBuffers(n, dcbs, dszs, ccbs, cszs);
    }
    return (rc == 0) ? 1 : -1;
}

extern "C" int bbios_bbgpu_ios_ding_dong(uint32_t ring_id, uint32_t next_offs_dw) {
    if (!g_bbgpu_active.load(std::memory_order_acquire)) {
        return -1;
    }
    Libraries::GnmDriver::sceGnmDingDong(ring_id, next_offs_dw);
    return 0;
}

extern "C" void bbios_bbgpu_ios_shutdown(void) {
    std::scoped_lock lock{g_bbgpu_mutex};
    g_bbgpu_active.store(false, std::memory_order_release);
    Libraries::Kernel::StopKernelService();
    delete g_window;
    g_window = nullptr;
    g_symbols.clear();
}

#else /* !BBIOS_HAS_BBGPU_MOLTENVK — lightweight fallback when libbbgpu_ios.a is not linked */

extern "C" void bbios_bbgpu_ios_set_metal_layer(void *, uint32_t, uint32_t, float) {}
extern "C" int bbios_bbgpu_ios_init(void *, const char *, uint32_t, uint32_t, float) { return -1; }
extern "C" bool bbios_bbgpu_ios_is_active(void) { return false; }
extern "C" uintptr_t bbios_bbgpu_ios_resolve_nid(const char *) { return 0; }
extern "C" int bbios_bbgpu_ios_submit_gnm(uint32_t, const void *const *, const uint32_t *,
                                          const void *const *, const uint32_t *,
                                          bool, uint32_t, int32_t, uint32_t, int64_t) {
    return -1;
}
extern "C" int bbios_bbgpu_ios_ding_dong(uint32_t, uint32_t) { return -1; }
extern "C" void bbios_bbgpu_ios_shutdown(void) {}

#endif /* BBIOS_HAS_BBGPU_MOLTENVK */
