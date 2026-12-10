#!/usr/bin/env bash
# ==============================================================================
# Bloodborne-iOS — Caminho B (shadPS4 video_core + MoltenVK.xcframework on iOS)
#
# Run this script on your macOS VM (WSM) inside the Bloodborne-iOS repo root:
#   chmod +x scripts/setup_ios_moltenvk.sh
#   ./scripts/setup_ios_moltenvk.sh
#
# What it does:
#   1. Verifies Xcode CLI, cmake, ninja, glslangValidator, xcodegen.
#   2. Clones Supermedo/bloodborne_pc (shallow) into external/bloodborne_pc.
#   3. Fetches MoltenVK.xcframework (iOS arm64), Vulkan-Headers, fmt,
#      tsl-robin-map, VulkanMemoryAllocator, xxHash, Zydis, and Boost headers
#      into external/ios-deps/ (gitignored).
#   4. Applies scripts/patch_bbgpu_ios_arm64.py for iOS ARM64 compatibility.
#   5. Cross-compiles libbbgpu_ios.a for iphoneos (arm64, -fno-fast-math, -O3).
#   6. Generates the Xcode project with MoltenVK + libbbgpu_ios.a enabled.
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT_DIR="${REPO_ROOT}/external"
DEPS_DIR="${EXT_DIR}/ios-deps"
BBPC_DIR="${EXT_DIR}/bloodborne_pc"
BUILD_DIR="${REPO_ROOT}/build/bbgpu-ios"

MOLTENVK_VERSION="${MOLTENVK_VERSION:-v1.4.2}"
VULKAN_HEADERS_TAG="${VULKAN_HEADERS_TAG:-vulkan-sdk-1.4.363.0}"
FMT_TAG="${FMT_TAG:-11.1.4}"
ROBIN_MAP_TAG="${ROBIN_MAP_TAG:-v1.3.0}"
VMA_TAG="${VMA_TAG:-v3.2.1}"
XXHASH_TAG="${XXHASH_TAG:-v0.8.3}"
ZYDIS_TAG="${ZYDIS_TAG:-v4.1.1}"

echo "=== [1/6] Checking macOS / Xcode / CMake toolchain ==="
for tool in git cmake ninja xcodebuild xcrun python3 curl tar; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: Missing required tool '$tool'. Install via Homebrew: brew install cmake ninja glslang xcodegen"
    exit 1
  fi
done

if ! command -v glslangValidator >/dev/null 2>&1 && ! command -v glslang >/dev/null 2>&1; then
  echo "ERROR: glslangValidator not found. Run: brew install glslang"
  exit 1
fi

IOS_SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
echo "  iPhoneOS SDK: ${IOS_SDK_PATH}"
mkdir -p "${EXT_DIR}" "${DEPS_DIR}"

echo "=== [2/6] Cloning/updating Supermedo/bloodborne_pc ==="
if [ ! -d "${BBPC_DIR}/gpu" ]; then
  git clone --depth 1 https://github.com/Supermedo/bloodborne_pc.git "${BBPC_DIR}"
else
  echo "  Already present at ${BBPC_DIR}"
fi
git -C "${BBPC_DIR}" submodule update --init --depth 1 gpu/third_party/miniz gpu/third_party/magic_enum

echo "=== [3/6] Fetching iOS ARM64 GPU dependencies into external/ios-deps/ ==="

# 3a. MoltenVK.xcframework (official Khronos release tarball includes ios-arm64 slice)
MVK_DIR="${DEPS_DIR}/MoltenVK"
if [ ! -d "${MVK_DIR}/MoltenVK.xcframework" ]; then
  echo "  Downloading MoltenVK ${MOLTENVK_VERSION}..."
  mkdir -p "${MVK_DIR}"
  MVK_TAR="${DEPS_DIR}/MoltenVK.tar"
  curl -fL "https://github.com/KhronosGroup/MoltenVK/releases/download/${MOLTENVK_VERSION}/MoltenVK-ios.tar" -o "${MVK_TAR}"
  tar -xf "${MVK_TAR}" -C "${MVK_DIR}"
  # Normalize path so MoltenVK.xcframework is directly under external/ios-deps/MoltenVK/
  # (release ships both static/ and dynamic/ variants; prefer the static one, embed: false).
  FOUND_XCFW="$(find "${MVK_DIR}" -maxdepth 6 -type d -name 'MoltenVK.xcframework' | sort | grep '/static/' | head -n 1 || true)"
  if [ -z "${FOUND_XCFW}" ]; then
    FOUND_XCFW="$(find "${MVK_DIR}" -maxdepth 6 -type d -name 'MoltenVK.xcframework' | sort | head -n 1)"
  fi
  if [ -z "${FOUND_XCFW}" ]; then
    echo "ERROR: MoltenVK.xcframework not found inside downloaded archive."
    exit 1
  fi
  if [ "${FOUND_XCFW}" != "${MVK_DIR}/MoltenVK.xcframework" ]; then
    mv "${FOUND_XCFW}" "${MVK_DIR}/MoltenVK.xcframework"
  fi
  rm -f "${MVK_TAR}"
else
  echo "  MoltenVK.xcframework already present."
fi

fetch_git_dep() {
  local name="$1"
  local url="$2"
  local tag="$3"
  local target="${DEPS_DIR}/${name}"
  if [ ! -d "${target}" ]; then
    echo "  Cloning ${name} (${tag})..."
    git clone --depth 1 --branch "${tag}" "${url}" "${target}"
  else
    echo "  ${name} already present."
  fi
}

fetch_git_dep "Vulkan-Headers"        "https://github.com/KhronosGroup/Vulkan-Headers.git"       "${VULKAN_HEADERS_TAG}"
fetch_git_dep "fmt"                   "https://github.com/fmtlib/fmt.git"                        "${FMT_TAG}"
fetch_git_dep "robin-map"             "https://github.com/Tessil/robin-map.git"                  "${ROBIN_MAP_TAG}"
fetch_git_dep "VulkanMemoryAllocator" "https://github.com/GPUOpen-LibrariesAndSDKs/VulkanMemoryAllocator.git" "${VMA_TAG}"
fetch_git_dep "xxHash"                "https://github.com/Cyan4973/xxHash.git"                   "${XXHASH_TAG}"

if [ ! -d "${DEPS_DIR}/zydis" ]; then
  echo "  Cloning Zydis (${ZYDIS_TAG}) with zycore..."
  git clone --depth 1 --branch "${ZYDIS_TAG}" --recursive https://github.com/zyantific/zydis.git "${DEPS_DIR}/zydis"
else
  echo "  zydis already present."
fi

# Boost headers: reuse Homebrew boost if installed, otherwise tell user to brew install boost
BOOST_INCLUDE=""
for cand in "/opt/homebrew/include" "/usr/local/include" "${DEPS_DIR}/boost/include"; do
  if [ -f "${cand}/boost/icl/interval_set.hpp" ] && [ -f "${cand}/boost/asio/io_context.hpp" ]; then
    BOOST_INCLUDE="${cand}"
    break
  fi
done
if [ -z "${BOOST_INCLUDE}" ]; then
  echo "ERROR: Boost headers (boost/icl + boost/asio) not found."
  echo "  Run: brew install boost"
  exit 1
fi
echo "  Boost headers: ${BOOST_INCLUDE}"

echo "=== [4/6] Patching upstream bloodborne_pc/gpu for iOS ARM64 ==="
git -C "${BBPC_DIR}" checkout -- gpu/
python3 "${REPO_ROOT}/scripts/patch_bbgpu_ios_arm64.py" "${BBPC_DIR}/gpu"

echo "=== [5/6] Cross-compiling libbbgpu_ios.a (iphoneos arm64, -fno-fast-math) ==="
cmake -S "${REPO_ROOT}/cmake" -B "${BUILD_DIR}" -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS \
  -DCMAKE_OSX_SYSROOT="${IOS_SDK_PATH}" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 \
  -DCMAKE_BUILD_TYPE=Release \
  -DBBIOS_REPO_ROOT="${REPO_ROOT}" \
  -DBBPC_GPU_DIR="${BBPC_DIR}/gpu" \
  -DBBIOS_DEPS_DIR="${DEPS_DIR}" \
  -DBBIOS_BOOST_INCLUDE="${BOOST_INCLUDE}"

cmake --build "${BUILD_DIR}" --target bbgpu_ios -j "$(sysctl -n hw.ncpu)" -- -k 0

echo "=== [6/6] Build complete ==="
ls -lh "${BUILD_DIR}/libbbgpu_ios.a"
echo ""
echo "Next step: generate Xcode project with Path B (MoltenVK + bbgpu) enabled:"
echo "  xcodegen generate --spec project_bbgpu_ios.yml"
echo '  xcodebuild -project BloodborneiOS.xcodeproj -scheme BloodborneiOS -configuration Release -sdk iphoneos -arch arm64 CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO build'
