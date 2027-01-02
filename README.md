# 群星终端安全软件 StarlingsEndpointSecurity

轻量级 Windows 终端安全原型，当前版本 **build 1002**。核心服务为纯 C++17 + CMake，安装包使用 Inno Setup 7（`.iss` 脚本，LZMA2 压缩）；桌面界面由 Tauri v2（Rust + 纯 HTML/CSS/JS，零 npm 依赖）实现，替换了早期的 Dear ImGui + DX11 界面。

## 安全设计原则（重要）

本原型早期版本曾采用 `NtSuspendProcess` 全线程挂起新进程与 `StarlingsWebFilter.dll` 全进程注入 inline Hook 网页过滤，实测会导致第三方软件在初始化或 IPC 超时期间异常退出。当前版本已完成安全整改：

1. **彻底移除进程挂起**：源码中不再调用 `NtSuspendProcess` / `NtResumeProcess`。进程监控发现新进程时，仅以 `PROCESS_QUERY_LIMITED_INFORMATION` 只读打开进程获取映像路径并扫描上报，**不挂起线程、不终止进程、不自动隔离**。
2. **彻底移除 DLL 注入与 inline Hook**：删除 `webfilter_dll.cpp` 及 `StarlingsWebFilter.dll` 构建目标与安装包负载，删除 `CreateRemoteThread` 注入逻辑。网页过滤功能在 UI 与服务端均强制停用（开关置灰，状态 `enabled: false`）。
3. **手动扫描也只读**：`scan_path` 指令统一使用 `remediate=false` 扫描，命中 YARA 规则仅报告结果并写入实时事件，不修改源文件。隔离区恢复/删除/销毁仅在用户在隔离区列表中手动点击时执行。
4. **自身排除**：进程监控通过 `NtQueryInformationProcess` 向上追溯父进程链，排除产品自身进程及其派生子进程（如 WebView2）。

## 功能概览

| 模块 | 实现 |
|---|---|
| 病毒扫描 | 官方 libyara v4.6.0 C API + RAII 封装；按目录编译 `.yar/.yara`，`yr_scanner_scan_mem` / `yr_scanner_scan_proc` |
| 银狐启发引擎 | 全链路启发：PE 结构/节区熵/RWX/加壳节名/入口点越界/overlay/导入表/版本信息冒充/诱饵文件名/双扩展名/Authenticode 签名与目录签名回退、脚本、LNK、Office 宏、ZIP/ISO 压缩包内文件名、进程命令行行为；输出评分与命中信号，恶意/可疑两档阈值按 6 类独立配置并持久化到 `%ProgramData%\StarlingsEndpointSecurity\heuristic.json` |
| 行为评分 | ONNX Runtime C++ API 动态加载（`LoadLibraryW` + `OrtGetApiBase`）；16 维 PE/熵/API 特征；DLL 或模型缺失时降级为纯 YARA |
| 进程监控 | 纯用户态只读监控：WMI `Win32_ProcessStartTrace` 事件订阅，失败回退 `CreateToolhelp32Snapshot` 500ms 轮询；只读取路径并扫描上报，不挂起、不注入、不终止；同镜像+命令行 45 秒节流去重 |
| 扫描加速与历史 | 按「路径 + 文件大小 + 最后写入时间」缓存扫描结果（TTL 5 分钟、上限 512 条）；环形缓冲保留最近 200 条扫描历史，阈值变更自动清空缓存 |
| 定时与自动扫描 | 服务内调度线程：到点扫描桌面/下载/TEMP/用户启动目录（时间与频率可配，默认关闭）；U 盘等可移动驱动器插入自动扫描根目录（默认开启）；配置持久化到 `%ProgramData%\StarlingsEndpointSecurity\schedule.json` |
| 右键扫描 | 资源管理器右键「用群星终端安全扫描」（目录/驱动器，Inno Setup 注册表项），UI 以 `--scan <path>` 启动后自动切换到扫描页执行 |
| 严格模式自保护 | 纯用户态：进程 DACL（仅 SYSTEM 可终止/写入）、安装目录/隔离区/备份目录 ACL、注册表（服务键/Winlogon/IFEO/Defender 策略/HKU Run 等）与启动目录/调试器/模块监控、`StarlingsEndpointSecurityGuard.exe` 服务/进程双模式互保与 SHA-256 备份恢复、心跳与维护标记 |
| 用户态沙箱 | Job Object + `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + Low IL + 完成端口行为观察（需用户手动提交样本） |
| 威胁处置 | 手动隔离时：AES-256-GCM 加密移入隔离区 + DPAPI 保护密钥 + JSON 元数据；支持详情预览、手动恢复 / 删除 / 3 遍随机覆写彻底销毁 |
| 网页过滤 | **已停用**（移除 DLL 注入与 Hook 代码）；仅保留纯规则匹配函数供自测离线评估 |
| 在线更新 | WinHTTP 拉取 `version.json`，按 `buildversion` 比较并显示 `setupdownloadurl`，可下载安装包 |
| Windows 服务 | `StarlingsEndpointSecuritySvc.exe`（`SERVICE_AUTO_START`，SYSTEM 权限），命名管道 `\\.\pipe\StarlingsEndpointSecurityControl` |
| 界面 | Tauri v2（Rust + 纯 HTML/CSS/JS），WinUI 3 Fluent 云母风格，跟随系统可切换浅色/深色、「群星星光」四芒星徽、自绘标题栏与窗口按钮、4 大分类、扫描信号权重条形图、自保护事件时间线、扫描历史、启发阈值设置与日志导出 |
| 安装包 | `StarlingsEndpointSecuritySetup.exe`，Inno Setup 7 脚本 `installer/starlings.iss`（LZMA2 压缩、简体中文/英文向导），安装/卸载服务复用 `StarlingsEndpointSecuritySvc.exe --install / --uninstall / --unprotect` |

## 目录结构

```
.
├── CMakeLists.txt                 # 根工程
├── version.rc                     # build 1002 版本资源
├── version.json                   # 更新清单样例
├── include/ / src/                # 核心模块（YARA、ML、监控、沙箱、隔离区、更新、服务）
├── tauri-app/                     # Tauri v2 界面：Rust 管道客户端 + ui/ 纯前端 + icons/
├── installer/                     # Inno Setup 安装包脚本 starlings.iss（旧 C++ 向导源码保留供参考）
├── tools/                         # 资源生成、图标转换、核心自测与离线误报评估工具
├── assets/ rules/                 # 自绘 PNG/ICO 资源、EICAR 测试规则
├── third_party/                   # libyara v4.6.0、ONNX Runtime 头与 DLL
├── 调研笔记.md                     # 第一阶段源码调研记录
└── RELEASE_NOTES.md               # build 1002 发布说明
```

## 编译

环境：Windows 10/11 x64，Visual Studio 2022 或更新版本，CMake 3.20+，Rust 工具链（`stable-x86_64-pc-windows-msvc`）与 WebView2 运行时。

Cargo 建议使用国内镜像（例如中科大 `sparse+https://mirrors.ustc.edu.cn/crates.io-index/`）。

```powershell
cd tauri-app
cargo +stable-x86_64-pc-windows-msvc build --release
cd ..
cmake -S . -B build -A x64
cmake --build build --config Release
```

若 `tauri-app/target/release/StarlingsEndpointSecurity.exe` 已存在，CMake 直接复用；否则自动调用 cargo 构建，也可通过 `-DTAURI_EXE=<path>` 指定。

产物：
- `tauri-app\target\release\StarlingsEndpointSecurity.exe`（Tauri 主程序）
- `build\Release\StarlingsEndpointSecuritySvc.exe`
- `build\installer\Release\StarlingsEndpointSecuritySetup.exe`
- `build\Release\StarlingsEndpointSecuritySelfTest.exe`（自测程序）
- `build\Release\OfflineScanEval.exe`（离线检出率/误报率评估工具）

依赖已随仓库提供（位于 `third_party/`），源自国内镜像与官方发布包：
- libyara v4.6.0：`https://gitee.com/mirrors/yara.git`（tag `v4.6.0`，移除需 `jansson.h` 的 `cuckoo.c`）
- ONNX Runtime v1.19.2：头文件取自官方 tag，`onnxruntime.dll` 取自清华 PyPI 镜像 `onnxruntime-1.19.2-cp311-cp311-win_amd64.whl`

## 安装与运行

以管理员身份执行以下任一方式：

```powershell
.\build\installer\Release\StarlingsEndpointSecuritySetup.exe
# 或仅注册服务
.\build\Release\StarlingsEndpointSecuritySvc.exe --install
```

卸载：通过「设置 → 应用 → 已安装的应用」卸载，或运行安装目录中的 `unins000.exe`；也可直接执行 `StarlingsEndpointSecuritySvc.exe --uninstall` 仅移除服务。严格模式会收紧安装目录 ACL，ISS 卸载与升级前会自动执行 `StarlingsEndpointSecuritySvc.exe --unprotect` 恢复目录权限后再移除服务；如需手动恢复也可直接运行该命令。
控制台调试：`StarlingsEndpointSecuritySvc.exe --console`（Ctrl+C 退出）。

服务与 UI 通过命名管道通信，仅接受已提权管理员或 SYSTEM 令牌的客户端（`IsCallerTrusted`）。Tauri 主程序启动时若未提权，会通过 `ShellExecuteW("runas")` 自行请求管理员权限。

## 界面结构（Tauri v2 / WinUI 3 Fluent）

采用 WinUI 3 Fluent 设计令牌与云母分层背景，支持「跟随系统 / 浅色 / 深色」三种主题（持久化于 `localStorage["ses.ui.theme"]`），主界面徽标为「群星星光」四芒星徽，应用图标、分类与按钮图标使用指定资源。标题栏自绘，支持通过 Rust 命令拖动与双击最大化，关闭/最小化/最大化按钮自绘。

左侧 4 大分类：

1. **威胁与情报**：状态横幅与快捷操作、5 项防护统计、严格模式自保护状态与事件时间线、可筛选的实时事件流、隔离区详情预览与恢复/删除/彻底销毁
2. **扫描与沙箱**：按路径只读扫描（YARA + 银狐启发 + ONNX 可选）、启发信号权重条形图、扫描历史（可填入路径或清空）、Job Object 沙箱提交与行为报告
3. **设置与更新**：外观主题、防护开关、网页过滤状态（停用）、build 在线检查与下载、银狐启发 6 类阈值滑块（保存/恢复默认）、诊断日志导出
4. **关于与交流**：版本信息、参考项目说明与交流入口

### 主要 IPC 指令

命名管道帧为 4 字节小端长度 + UTF-8 JSON。除原有 `status` / `scan_path` / `quarantine_*` / `set_*` / `webfilter_*` / `check_update` / `download_update` 外，新增：

| 指令 | 说明 |
|---|---|
| `scan_history` / `scan_history_clear` | 读取最近 200 条扫描历史及缓存条目数 / 清空历史 |
| `heuristic_config` / `set_heuristic_config` | 读取默认与当前阈值 / 更新 6 类阈值（`config` 对象或 `reset: true`），持久化并清空缓存 |
| `quarantine_get` | 按 `id` 读取隔离对象元数据用于详情预览 |
| `export_logs` | 合并 Logs 目录 `*.log` 导出到 `%ProgramData%\StarlingsEndpointSecurity\Exports\` |
| `selfprotect_status` / `guard_event` | 自保护状态查询与守护进程事件上报 |
| `schedule_get` / `set_schedule` | 定时扫描与 U 盘自动扫描配置读取 / 更新（`config` 对象），持久化到 `schedule.json` 并广播变更事件 |

## 更新机制（version.json）

默认清单地址：

```
https://github.com/HaoKernel/StarlingsEndpointSecurity/raw/refs/heads/main/version.json
```

格式（数组首元素）：

```json
[
  {
    "buildversion": "1002",
    "setupdownloadurl": "null"
  }
]
```

- 当前构建号为 `1002`（见 `include/av_common.h::kBuildVersion` 与 `version.rc`）。
- 远端 `buildversion` 大于当前值时，界面「设置与更新」显示新版本提示。
- `setupdownloadurl` 为 `"null"` 时只提示有新版本，不提供下载；填写有效 `http(s)` 链接后，可点击「下载安装包」。
- 网络受限时可通过环境变量 `SES_VERSION_URL` 指向国内镜像，例如：
  ```powershell
  $env:SES_VERSION_URL = "https://your-mirror.example.com/version.json"
  ```

## 参考项目与调研依据

第一阶段真实源码调研记录见 `调研笔记.md`，主要参考：
- `87owo/PYAS`：轮询式进程监控与文件覆写思路（仅参考结构；本版本已移除挂起机制）
- `MelixLab/XIGUASecurity10x`：WMI `Win32_ProcessStartTrace`、命名管道与隔离区 JSON 元数据目录结构
- `VirusTotal/yara` (libyara v4.6.0)：C API 签名与编译/扫描流程

Job Object 用户态沙箱、AES-GCM + DPAPI 隔离区与在线更新为本原型基于 Windows 公开 API 的设计。

## 已知限制

- 纯用户态只读进程监控在进程创建后异步扫描，不提供创建前阻断能力（这是为保证第三方软件稳定性主动放弃的能力）。
- 严格模式自保护为纯用户态实现：可阻止普通管理员/用户终止进程、篡改安装目录与服务配置，并以守护进程互保恢复；若恶意程序已以 SYSTEM 权限运行，仍可绕过或与本产品竞争，不能替代内核驱动级防护。
- 控制台调试模式 `--console` 会跳过进程/文件 ACL 加固与守护进程互保，仅供开发验证；正式防护需以 Windows 服务方式安装运行。
- 当前仓库自带规则为 EICAR 测试规则（1 条），另含银狐启发规则与特征库；未提供大规模真实病毒库与 ONNX 模型文件（按设计降级为纯 YARA + 启发）。
- libyara 未编入 `cuckoo`（缺 `jansson.h`）与 `hash` 模块；若 YARA 规则使用 `hash.*` 需补入 `libyara/modules/hash/hash.c` 并重新构建。

## 自测与离线误报评估

```powershell
# 核心模块自测（26 项）
.\build\Release\StarlingsEndpointSecuritySelfTest.exe

# 银狐全链路启发合成样本评估（24 项，静态文件 + 命令行行为）
.\build\Release\HeuristicEval.exe

# 离线只读检出率与误报率评估（不监控进程、不注入、不隔离、不修改源文件）
.\build\Release\OfflineScanEval.exe <临时测试目录> <rules目录>
```

`OfflineScanEval` 评估三组样本：20 份 EICAR 阳性对照、14 份边界对抗阴性样本（近似特征/残缺特征/高熵随机数据）、本机 `System32` 与 `Program Files` 正常 EXE/DLL。测试结束自动清理自生成的临时样本。

当前规则集下实测结果：
- EICAR 阳性检出：**20/20（100%）**
- 边界对抗阴性误报：**0/14（0%）**
- 本机真实正常文件误报：**0/230（0%）**，全部源文件保持未改动

> 注意：上述 0% 误报率仅代表当前自带的 EICAR 规则集在这些样本上的表现，不代表加入大规模真实病毒库后的误报率。
