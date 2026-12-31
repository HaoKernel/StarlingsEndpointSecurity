# 纯 C++17 安装包：所有负载以 RCDATA 资源嵌入 StarlingsEndpointSecuritySetup.exe。
set(PAYLOAD_DIR "${CMAKE_BINARY_DIR}/payload")
file(MAKE_DIRECTORY "${PAYLOAD_DIR}/rules")

function(rc_path p)
  string(REPLACE "\\" "/" out "${p}")
  set(RC_PATH_OUT "${out}" PARENT_SCOPE)
endfunction()

set(RC_CONTENT "#include <winver.h>\n101 ICON \"")
rc_path("${AV_ROOT}/tauri-app/icons/icon.ico")
string(APPEND RC_CONTENT "${RC_PATH_OUT}\"\n")

set(PAYLOAD_ENTRIES
  "10 RCDATA \"${PAYLOAD_DIR}/StarlingsEndpointSecurity.exe\""
  "11 RCDATA \"${PAYLOAD_DIR}/StarlingsEndpointSecuritySvc.exe\""
  "12 RCDATA \"${PAYLOAD_DIR}/onnxruntime.dll\""
  "13 RCDATA \"${PAYLOAD_DIR}/assets/banner.png\""
  "14 RCDATA \"${PAYLOAD_DIR}/assets/shield.ico\""
  "15 RCDATA \"${PAYLOAD_DIR}/rules/eicar.yar\""
  "16 RCDATA \"${PAYLOAD_DIR}/rules/silverfox.yar\""
  "17 RCDATA \"${PAYLOAD_DIR}/StarlingsEndpointSecurityGuard.exe\""
)
foreach(entry IN LISTS PAYLOAD_ENTRIES)
  string(APPEND RC_CONTENT "${entry}\n")
endforeach()

string(APPEND RC_CONTENT "1 VERSIONINFO\n FILEVERSION 1,0,0,1000\n PRODUCTVERSION 1,0,0,1000\n BEGIN\n")
string(APPEND RC_CONTENT "  BLOCK \"StringFileInfo\" BEGIN BLOCK \"040904b0\" BEGIN\n")
string(APPEND RC_CONTENT "   VALUE \"CompanyName\", \"HaoKernel\"\n")
string(APPEND RC_CONTENT "   VALUE \"FileDescription\", \"StarlingsEndpointSecurity (群星终端安全软件) Installer\"\n")
string(APPEND RC_CONTENT "   VALUE \"FileVersion\", \"build 1000\"\n")
string(APPEND RC_CONTENT "   VALUE \"ProductName\", \"群星终端安全软件 StarlingsEndpointSecurity\"\n")
string(APPEND RC_CONTENT "   VALUE \"ProductVersion\", \"build 1000\"\n")
string(APPEND RC_CONTENT "  END END\n END\n")

set(GEN_RC "${CMAKE_CURRENT_BINARY_DIR}/setup_resources.rc")
file(WRITE "${GEN_RC}" "${RC_CONTENT}")

add_executable(StarlingsEndpointSecuritySetup WIN32 setup_main.cpp "${GEN_RC}")
add_dependencies(StarlingsEndpointSecuritySetup StarlingsEndpointSecuritySvc StarlingsEndpointSecurityGuard PrepareAssets)
target_include_directories(StarlingsEndpointSecuritySetup PRIVATE "${AV_ROOT}/include")
target_link_libraries(StarlingsEndpointSecuritySetup PRIVATE av_core comctl32 gdiplus shell32 advapi32 ole32)
target_compile_options(StarlingsEndpointSecuritySetup PRIVATE /W4 /utf-8 /EHsc)
set_target_properties(StarlingsEndpointSecuritySetup PROPERTIES LINK_FLAGS "/MANIFESTDEPENDENCY:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
