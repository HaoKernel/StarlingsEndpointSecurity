# StarlingsEndpointSecurity（群星终端安全软件）build 1002 发布说明

## 版本信息

- **Build**：`1002`
- **目标平台**：Windows 10/11 x64
- **发布时间**：2027-01-02
- **升级清单**：`version.json`（`buildversion: "1002"`）

## build 1002 变更（主动扫描扩展）

1. **定时扫描调度器**（新增 `include/av_scheduler.h`、`src/av_scheduler.cpp`）
   - 服务内后台线程每 15 秒轮询：本地时间匹配配置（HH:MM + 每天/工作日/指定星期）且当日未执行时，对目标目录集执行只读扫描；默认目标为桌面、下载、TEMP、用户启动目录（银狐常见投递落点）。
   - 配置持久化至 `%ProgramData%\StarlingsEndpointSecurity\schedule.json`，当日去重标记随配置写入，重启不会重复执行。
   - 新 IPC 指令 `schedule_get` / `set_schedule`；`status` 响应新增 `schedule` 对象（含最近执行摘要）。
2. **U 盘等可移动驱动器插入自动扫描**
   - 调度线程轮询 `GetLogicalDrives` + `GetDriveTypeW`，发现新挂载的 `DRIVE_REMOVABLE` 卷后自动扫描根目录（只读，不自动处置），每卷记录最近扫描结果。
   - 开关 `auto_scan_removable` 默认开启，可在设置页关闭。
3. **资源管理器右键扫描**
   - 安装包新增 `[Registry]`：`Directory` 与 `Drive` 的 `shell\StarlingsScan` 项（"用群星终端安全扫描"，带盾牌图标），命令为 `StarlingsEndpointSecurity.exe --scan "<路径>"`；卸载自动清理。
   - UI 宿主解析 `--scan` 参数：启动后自动切换到扫描页并执行扫描；同时修复 `BUILD_VERSION` 常量自 build 1000 起未同步的问题（现随版本推进至 1002）。
4. **SelfTest 新增 4 项调度器配置测试**：默认目标非空、JSON 往返一致、非法时间/频率 Clamp 归一、`9:5` 归一为 `09:05`。
5. **版本元数据同步**：`version.json`、`version.rc`、`installer/starlings.iss`、`tauri-app/src/main.rs` 推进至 build 1002。

## build 1001 变更（卸载体验修复）

1. **新增 `--unprotect` 命令行参数**
   - `StarlingsEndpointSecuritySvc.exe --unprotect`：对安装目录与 `%ProgramData%\StarlingsEndpointSecurity` 调用 `UnprotectDirectoryTree`，接管所有权并写入宽松 DACL（管理员/SYSTEM 完全控制、Everyone 只读），彻底移除严格模式自保护设置的 PROTECTED_DACL 标志。
   - 修复问题：build 1000 在严格模式下卸载时，目录 ACL 会阻挡 Inno Setup 删除安装目录文件，导致卸载残留。
2. **安装包卸载/升级流程接入 `--unprotect`**
   - `[UninstallRun]` 在 `--uninstall` 前先执行 `--unprotect`。
   - 升级安装（`PrepareToInstall`）先 `--unprotect` 再 `--uninstall`，避免旧版目录 ACL 阻挡文件复制阶段。
3. **版本元数据同步**
   - `version.json`、`version.rc`、`installer/starlings.iss` 版本号推进至 build 1001。

---

# StarlingsEndpointSecurity（群星终端安全软件）build 1000 历史发布说明

## 版本信息

- **Build**：`1000`
- **目标平台**：Windows 10/11 x64
- **发布时间**：2026-12-31
- **升级清单**：`version.json`（`buildversion: "1000"`, `setupdownloadurl: "null"`）

## 重要安全整改（稳定性修复）

针对早期版本在真实桌面环境运行导致第三方软件报错退出的问题，本版本进行了彻底整改：

1. **移除全部进程挂起机制**
   - 删除 `NtSuspendProcess` / `NtResumeProcess` 动态调用与全部挂起代码。
   - 进程启动监控改为**只读扫描上报**：仅打开进程读取映像路径并调用 YARA 扫描，不挂起线程、不终止进程、不自动隔离文件。
2. **移除 DLL 注入式网页过滤**
   - 删除 `StarlingsWebFilter.dll` 源码与构建目标，安装包不再包含该 DLL。
   - 删除 `CreateRemoteThread` 注入器与全部 `wininet`/`winhttp`/`urlmon` inline Hook 逻辑。
   - 网页过滤开关在服务端和 UI 中强制关闭（置灰停用），杜绝向第三方进程写入代码导致崩溃的风险。
3. **手动扫描只读化**
   - 界面「立即扫描 / 自定义扫描」仅返回检测结果与事件记录，不移动、不删除源文件。
   - 隔离区恢复/删除/销毁仅在隔离区列表中由用户手动点击触发。
4. **UI 与事件文案同步整改**
   - 威胁提示改为「检测到威胁（只读扫描上报，未隔离）」，不再误导为已拦截。
   - 实时事件颜色适配 `high / medium / low / info` 等级映射。

## 界面与交互（Tauri v2 / WinUI 3 Fluent）

- 移除 Dear ImGui + DX11 C++ UI，使用 Tauri v2（Rust + 纯 HTML/CSS/JS，零 npm 依赖）。
- WinUI 3 Fluent 云母分层背景与设计令牌，支持「跟随系统 / 浅色 / 深色」切换并持久化；软件内主徽标采用「群星星光」四芒星徽，应用图标、4 个分类图标与按钮图标沿用指定图标资源。
- 自绘标题栏与关闭 / 最小化 / 最大化按钮，支持拖动窗口与双击最大化；左侧 4 大分类：威胁与情报、扫描与沙箱、设置与更新、关于与交流。
- 深度美化与增强：Fluent 微交互与动效、扫描结果启发信号权重条形图、扫描历史（含缓存命中标识）、自保护事件时间线、实时事件类型筛选、隔离区详情预览、银狐启发 6 类阈值滑块与诊断日志导出。
- 修复 IPC 重叠 I/O 在 `stop_event` 为空时错误调用双句柄等待导致连接即断的问题；修复重连未复位事件句柄的问题。
- 修复「交流」弹窗 2.5 秒节流误伤手动点击的问题：手动点击交流立即弹出，支持点击遮罩或「我知道了」关闭，关闭后可立即重开。
- 修复开关控件可访问性（`<input type="checkbox">` 改为透明覆盖层而非 `display:none`），支持键盘聚焦与 UIA 识别，停用态开关保持不可操作。
- 给主页「立即扫描」等深色按钮图标增加浅色衬底，提升深色卡片上的可见度。
- Tauri 主程序增加单实例互斥保护（`Local\StarlingsEndpointSecurityUI_SingleInstance`），重复启动时激活已有窗口并退出。
- 修复自测程序固定命名管道名与运行中的正式服务冲突导致 IPC 自测偶发失败的问题（`IpcServer`/`IpcClient` 支持自定义管道名，自测使用带 PID 的独立管道）。

## 在线更新

- 从 `https://github.com/HaoKernel/StarlingsEndpointSecurity/raw/refs/heads/main/version.json` 读取 `buildversion` 与 `setupdownloadurl`。
- 显示当前 build、远端 build 与下载链接；远端 build 更高且链接有效时可下载安装包。
- 支持环境变量 `SES_VERSION_URL` 覆盖为国内镜像。

## 核心能力

- libyara v4.6.0 官方 C API + RAII 封装（自带 EICAR 测试规则）
- ONNX Runtime C++ 行为评分，模型/DLL 缺失时降级纯 YARA
- WMI `Win32_ProcessStartTrace` + Toolhelp32 回退轮询，只读扫描上报
- Job Object + 受限令牌 Low IL 用户态沙箱（手动提交样本）
- AES-256-GCM + DPAPI 加密隔离区，JSON 元数据，手动恢复 / 删除 / 3 遍覆写彻底销毁
- Inno Setup 7 安装包（`installer/starlings.iss`，LZMA2 压缩，简体中文/英文向导），体积约 6.2 MB；安装/卸载服务复用 `StarlingsEndpointSecuritySvc.exe --install / --uninstall`

## 银狐全链路启发引擎

- 静态文件启发：PE 结构异常/节区熵/RWX/加壳节名/入口点越界/overlay/导入表/版本信息冒充/诱饵文件名/双扩展名，Authenticode 签名与目录签名回退（受信任签名 -45 分降权）；脚本、LNK、Office 宏文档、ZIP/ISO 压缩包内文件名启发。
- 命令行行为启发：Office/WPS 派生脚本宿主、编码 PowerShell、下载与反射加载、mshta/rundll32/regsvr32/certutil/bitsadmin/wmic/schtasks 等 LOLBin 组合，以及针对本产品服务/安装目录的篡改命令。
- 恶意/可疑两档阈值按 6 类独立配置（PE/脚本/LNK/Office/压缩包/行为），界面滑块调整后持久化到 `%ProgramData%\StarlingsEndpointSecurity\heuristic.json` 并清空扫描缓存立即生效。命中信号与权重在扫描结果中以条形图展示。

## 严格模式自保护（纯用户态）

- 进程 DACL：仅 SYSTEM 可终止/写入，管理员与普通用户仅可查询同步；安装目录、隔离区与备份目录 ACL 收紧（`PROTECTED_DACL`），管理员只读。
- 注册表与启动项监控：自身服务键、Winlogon、IFEO、Defender 策略、HKLM/HKU 各用户 Run/RunOnce/Policies\Run 以及启动目录；对自身服务键与 Winlogon 篡改自动恢复，删除 IFEO Debugger，恶意 Run/启动目录文件经行为启发判定后删除。
- 调试器与模块监控：`NtQueryInformationProcess` 调试端口/调试对象检测，模块白名单仅限 Windows 系统目录与安装目录。
- 守护互保：`StarlingsEndpointSecurityGuard.exe` 服务/进程双模式，单实例互斥，周期检查主服务存在/自动启动/ImagePath/运行状态并恢复，30 秒重申 ACL，备份 SHA-256 校验恢复二进制，心跳文件与命名管道事件上报；安装/升级/卸载通过 `maintenance.flag` 放行。

## 性能与降噪

- 扫描结果缓存：按「路径 + 大小 + 最后写入时间」缓存 5 分钟（上限 512 条），命中时跳过重复 YARA/启发/ML 计算且不重复广播事件；阈值变更自动清空缓存。
- 进程监控去重：同镜像 + 命令行 45 秒节流，减少短期重复拉起进程造成的重复扫描与事件风暴。
- 扫描历史：服务端环形缓冲保留最近 200 条扫描记录（含结论、威胁名、引擎、启发评分、耗时、缓存命中），支持界面查看与清空；诊断日志支持一键打包导出。

## 验证结果

- 核心模块自测 `StarlingsEndpointSecuritySelfTest.exe`：**26/26 通过**。
- 银狐全链路启发评估 `HeuristicEval.exe`：**24/24 通过**（静态文件启发与命令行行为启发，含良性样本零误报）。
- UI 自动化真实鼠标点击测试（UI Automation + `mouse_event`）：**16/16 通过**，覆盖 4 大分类切换、主页快捷按钮、扫描页输入路径并完整执行只读扫描（验证 UI → Rust → 管道 → 服务 → YARA 链路）、交流弹窗打开/关闭/立即重开、防护开关状态切换并恢复、网页过滤开关保持禁用、最小化/最大化/关闭窗口；标题栏拖动与双击最大化单独实测通过。
- 严格模式自保护实测（测试安装目录 `C:\SESTest`）：管理员 `OpenProcess(PROCESS_TERMINATE)` 返回 `ERROR_ACCESS_DENIED (5)`；管理员写入安装目录/隔离区/备份目录被拒；停止主服务或守护服务后 5 秒内互保拉起；篡改服务 `Start`/`ImagePath`、IFEO `Debugger` 与 Winlogon 自动恢复；恶意 HKU Run 值与启动目录 PowerShell 脚本被行为启发删除；`--uninstall` 后 ACL 通过 `UnprotectDirectoryTree` 恢复正常。
- 离线只读检出率与误报率评估（`OfflineScanEval.exe`）：
  - EICAR 阳性对照：20/20 检出（100%，本轮平均约 1.16ms）
  - 边界对抗阴性样本：14/14 判 clean（误报 0%，本轮平均约 1.49ms）
  - 本机正常 EXE/DLL（System32 + Program Files 第三方程序）：230/230 判 clean（误报 0%，本轮平均约 16.29ms），所有源文件未被修改
  - 注：上述误报率基于当前自带的单一 EICAR 规则集与纯 YARA 降级模式。

## 安装

以管理员身份运行 `StarlingsEndpointSecuritySetup.exe`，或执行：

```powershell
StarlingsEndpointSecuritySvc.exe --install
```

卸载：`StarlingsEndpointSecuritySetup.exe /uninstall` 或 `StarlingsEndpointSecuritySvc.exe --uninstall`。

> 若你曾运行过旧版本（含 DLL 注入 Hook），已注入的进程内存不会随服务停止自动恢复，请按提示重启相关软件或直接重启电脑以彻底清理。

## 已知事项

- 当前内置 EICAR 测试规则与银狐全链路启发引擎，未集成大规模真实病毒库与 ONNX 模型，属于验证框架与链路的安全原型。
- 纯用户态只读进程监控不提供进程创建前阻断；libyara 未编入 `cuckoo` 与 `hash` 模块。
- 严格模式自保护为纯用户态实现，未使用内核驱动；若恶意程序已以 SYSTEM 权限运行则可绕过，任务管理器结束主服务会失败（需先停止服务或卸载）。`--console` 开发模式跳过 ACL 与守护互保。
