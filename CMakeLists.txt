cmake_minimum_required(VERSION 3.20)
project(StarlingsEndpointSecurity VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(NOT WIN32)
  message(FATAL_ERROR "StarlingsEndpointSecurity targets Windows only.")
endif()

set(AV_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(AV_THIRD_PARTY "${AV_ROOT}/third_party" CACHE PATH "Path to third_party dependencies")

# ---------------------------------------------------------------------------
# libyara v4.6.0 (VirusTotal/yara, Gitee mirror: gitee.com/mirrors/yara tag v4.6.0)
# Windows build uses WinCrypt (HAVE_WINCRYPT_H) instead of OpenSSL, matching the
# official VS2019 project's module set minus HAVE_LIBCRYPTO/authenticode-parser.
# ---------------------------------------------------------------------------
set(YARA_SRC_DIR "${AV_THIRD_PARTY}/yara")
if(NOT EXISTS "${YARA_SRC_DIR}/libyara/include/yara.h")
  message(FATAL_ERROR "libyara source not found at ${YARA_SRC_DIR}. Clone https://gitee.com/mirrors/yara.git --branch v4.6.0")
endif()

file(GLOB YARA_CORE_C "${YARA_SRC_DIR}/libyara/*.c")
set(YARA_EXTRA_C
  "${YARA_SRC_DIR}/libyara/proc/windows.c"
  "${YARA_SRC_DIR}/libyara/modules/console/console.c"
  "${YARA_SRC_DIR}/libyara/modules/dex/dex.c"
  "${YARA_SRC_DIR}/libyara/modules/dotnet/dotnet.c"
  "${YARA_SRC_DIR}/libyara/modules/elf/elf.c"
  "${YARA_SRC_DIR}/libyara/modules/macho/macho.c"
  "${YARA_SRC_DIR}/libyara/modules/math/math.c"
  "${YARA_SRC_DIR}/libyara/modules/pe/pe.c"
  "${YARA_SRC_DIR}/libyara/modules/pe/pe_utils.c"
  "${YARA_SRC_DIR}/libyara/modules/string/string.c"
  "${YARA_SRC_DIR}/libyara/modules/tests/tests.c"
  "${YARA_SRC_DIR}/libyara/modules/time/time.c"
  "${YARA_SRC_DIR}/libyara/tlshc/tlsh_util.c"
  "${YARA_SRC_DIR}/libyara/tlshc/tlsh_impl.c"
  "${YARA_SRC_DIR}/libyara/tlshc/tlsh.c"
)

add_library(libyara STATIC ${YARA_CORE_C} ${YARA_EXTRA_C})
target_include_directories(libyara PUBLIC
  "${YARA_SRC_DIR}/libyara/include"
  "${YARA_SRC_DIR}/libyara"
  "${YARA_SRC_DIR}/libyara/include/authenticode-parser"
)
target_compile_definitions(libyara PRIVATE
  _CRT_SECURE_NO_WARNINGS
  HAVE_WINCRYPT_H
  USE_WINDOWS_PROC
  YR_BUILDING_STATIC_LIB
  BUCKETS_128
  CHECKSUM_1B
)
target_compile_options(libyara PRIVATE /W3)
target_link_libraries(libyara PUBLIC advapi32 ws2_32)

# ---------------------------------------------------------------------------
# UI: Tauri v2 (tauri-app/)，原 Dear ImGui + DX11 C++ UI 已移除。
# 若尚未预编译 Tauri 可执行文件，CMake 会调用 cargo 构建；
# 也可通过 -DTAURI_EXE=<path> 指定已有产物。
# ---------------------------------------------------------------------------
set(TAURI_EXE "${AV_ROOT}/tauri-app/target/release/StarlingsEndpointSecurity.exe"
    CACHE FILEPATH "Prebuilt Tauri UI executable")
if(NOT EXISTS "${TAURI_EXE}")
  add_custom_target(BuildTauriUI ALL
    COMMAND ${CMAKE_COMMAND} -E env "RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-msvc"
            cargo build --release
    WORKING_DIRECTORY "${AV_ROOT}/tauri-app"
    COMMENT "Building Tauri UI..."
  )
endif()

# ---------------------------------------------------------------------------
# ONNX Runtime headers (v1.19.2) + DLL (Tsinghua PyPI mirror onnxruntime wheel)
# The C++ wrapper is used with ORT_API_MANUAL_INIT and the DLL is loaded at
# runtime via LoadLibraryW + GetProcAddress("OrtGetApiBase"), so no import lib
# is required and a missing DLL degrades cleanly to YARA-only detection.
# ---------------------------------------------------------------------------
set(ORT_DIR "${AV_THIRD_PARTY}/onnxruntime")
add_library(onnxruntime_headers INTERFACE)
target_include_directories(onnxruntime_headers INTERFACE "${ORT_DIR}/include")

# ---------------------------------------------------------------------------
# Common core library
# ---------------------------------------------------------------------------
set(AV_COMMON_SOURCES
  src/av_common.cpp
  src/av_ipc.cpp
  src/av_service.cpp
  src/av_yara.cpp
  src/av_ml.cpp
  src/av_scan.cpp
  src/av_heuristic.cpp
  src/av_selfprotect.cpp
  src/av_intercept.cpp
  src/av_sandbox.cpp
  src/av_quarantine.cpp
  src/av_webfilter.cpp
  src/av_update.cpp
  src/av_scheduler.cpp
)
add_library(av_core STATIC ${AV_COMMON_SOURCES})
target_include_directories(av_core PUBLIC "${AV_ROOT}/include")
target_link_libraries(av_core PUBLIC
  libyara
  onnxruntime_headers
  advapi32 bcrypt crypt32 shell32 ole32 oleaut32 wbemuuid winhttp user32 kernel32
  wintrust version psapi
)
target_compile_definitions(av_core PUBLIC UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(av_core PRIVATE /W4 /utf-8 /EHsc)

# ---------------------------------------------------------------------------
# Windows Service executable: StarlingsEndpointSecuritySvc.exe
# ---------------------------------------------------------------------------
add_executable(StarlingsEndpointSecuritySvc WIN32 src/service_main.cpp version.rc)
target_link_libraries(StarlingsEndpointSecuritySvc PRIVATE av_core)
target_compile_options(StarlingsEndpointSecuritySvc PRIVATE /W4 /utf-8 /EHsc)

# 守护进程：与主服务互保，严格模式自保护（进程 DACL / 文件 ACL / 服务恢复）。
add_executable(StarlingsEndpointSecurityGuard WIN32 src/guard_main.cpp version.rc)
target_link_libraries(StarlingsEndpointSecurityGuard PRIVATE av_core)
target_compile_options(StarlingsEndpointSecurityGuard PRIVATE /W4 /utf-8 /EHsc)

# 安全整改：已移除 StarlingsWebFilter.dll 注入式 Hook 模块（源码已删除，不再构建）。

# ---------------------------------------------------------------------------
# Asset generator (pure C++17 PNG / ICO writer, no third-party deps)
# ---------------------------------------------------------------------------
add_executable(GenerateAssets tools/generate_assets.cpp)
target_compile_options(GenerateAssets PRIVATE /W4 /utf-8 /EHsc)

add_executable(OfflineScanEval tools/offline_scan_eval.cpp)
target_link_libraries(OfflineScanEval PRIVATE av_core)
target_compile_options(OfflineScanEval PRIVATE /W4 /utf-8 /EHsc)

# 临时 IPC 探测工具（build 1002 验证用，可随下个版本移除）
add_executable(IpcProbe tools/ipc_probe.cpp)
target_link_libraries(IpcProbe PRIVATE av_core)
target_compile_options(IpcProbe PRIVATE /W4 /utf-8 /EHsc)

# 银狐启发式合成样本测试（静态文件启发 + 命令行行为启发）
add_executable(HeuristicEval tools/heuristic_eval.cpp)
target_link_libraries(HeuristicEval PRIVATE av_core)
target_compile_options(HeuristicEval PRIVATE /W4 /utf-8 /EHsc)

option(AV_BUILD_UI_TEST "Build UI Automation click test utility" OFF)
if(AV_BUILD_UI_TEST)
  add_executable(UiClickCheck tools/ui_click_check.cpp)
  target_compile_options(UiClickCheck PRIVATE /W3 /utf-8 /EHsc)
endif()

add_executable(ConvertIcons tools/convert_icons.cpp)
target_compile_options(ConvertIcons PRIVATE /W4 /utf-8 /EHsc)

add_executable(StarlingsEndpointSecuritySelfTest tools/self_test.cpp)
target_link_libraries(StarlingsEndpointSecuritySelfTest PRIVATE av_core)
target_compile_options(StarlingsEndpointSecuritySelfTest PRIVATE /W4 /utf-8 /EHsc)

# 每次构建均重新生成并刷新安装payload，保证 RC 编译时全部资源文件已就绪。
add_custom_target(PrepareAssets ALL
  COMMAND $<TARGET_FILE:GenerateAssets> "${AV_ROOT}/assets"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/payload/assets"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/payload/rules"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${TAURI_EXE}" "${CMAKE_BINARY_DIR}/payload/StarlingsEndpointSecurity.exe"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:StarlingsEndpointSecuritySvc>" "${CMAKE_BINARY_DIR}/payload/StarlingsEndpointSecuritySvc.exe"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:StarlingsEndpointSecurityGuard>" "${CMAKE_BINARY_DIR}/payload/StarlingsEndpointSecurityGuard.exe"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${ORT_DIR}/lib/onnxruntime.dll" "${CMAKE_BINARY_DIR}/payload/onnxruntime.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${AV_ROOT}/assets/banner.png" "${CMAKE_BINARY_DIR}/payload/assets/banner.png"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${AV_ROOT}/tauri-app/icons/icon.ico" "${CMAKE_BINARY_DIR}/payload/assets/shield.ico"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${AV_ROOT}/rules/eicar.yar" "${CMAKE_BINARY_DIR}/payload/rules/eicar.yar"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${AV_ROOT}/rules/silverfox.yar" "${CMAKE_BINARY_DIR}/payload/rules/silverfox.yar"
  DEPENDS GenerateAssets StarlingsEndpointSecuritySvc StarlingsEndpointSecurityGuard
)

# ---------------------------------------------------------------------------
# Copy rules next to the service executable
# ---------------------------------------------------------------------------
add_custom_command(TARGET StarlingsEndpointSecuritySvc POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:StarlingsEndpointSecuritySvc>/rules"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${AV_ROOT}/rules/eicar.yar" "$<TARGET_FILE_DIR:StarlingsEndpointSecuritySvc>/rules/eicar.yar"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${AV_ROOT}/rules/silverfox.yar" "$<TARGET_FILE_DIR:StarlingsEndpointSecuritySvc>/rules/silverfox.yar"
)

# 守护进程与主服务放在同一目录，便于主服务按安装目录路径重新拉起
add_custom_command(TARGET StarlingsEndpointSecurityGuard POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE:StarlingsEndpointSecurityGuard>" "$<TARGET_FILE_DIR:StarlingsEndpointSecuritySvc>/StarlingsEndpointSecurityGuard.exe"
)

# ---------------------------------------------------------------------------
# Inno Setup 安装包（installer\starlings.iss），替代原纯 C++17 向导安装包。
# 原 C++ 向导源码保留在 installer/ 目录供参考，不再作为默认构建目标。
# ---------------------------------------------------------------------------
# 优先选择带官方简体中文语言文件的 Inno Setup 7
find_program(INNO_SETUP_COMPILER NAMES ISCC.exe
  PATHS
    "$ENV{ProgramFiles}/Inno Setup 7"
    "$ENV{LOCALAPPDATA}/Programs/Inno Setup 7"
    "C:/Program Files/Inno Setup 7"
    "C:/Program Files (x86)/Inno Setup 6"
    "$ENV{LOCALAPPDATA}/Programs/Inno Setup 6"
  NO_DEFAULT_PATH)
if(NOT INNO_SETUP_COMPILER)
  find_program(INNO_SETUP_COMPILER NAMES ISCC.exe)
endif()
if(INNO_SETUP_COMPILER)
  add_custom_target(BuildInnoSetupInstaller ALL
    COMMAND "${INNO_SETUP_COMPILER}" "${AV_ROOT}/installer/starlings.iss"
    DEPENDS PrepareAssets
    COMMENT "Building Inno Setup installer via ISCC..."
  )
else()
  message(WARNING "ISCC.exe not found; Inno Setup installer target is unavailable.")
endif()
