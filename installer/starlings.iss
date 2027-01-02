; 群星终端安全软件 StarlingsEndpointSecurity build 1002 — Inno Setup 安装脚本
; 编译命令：ISCC.exe installer\starlings.iss
; 输入：build\payload（由 CMake PrepareAssets 生成）、assets\shield.ico
; 输出：build\installer\Release\StarlingsEndpointSecuritySetup.exe
; 说明：服务安装/卸载复用 StarlingsEndpointSecuritySvc.exe --install / --uninstall，
;       卸载与升级前先调用 --unprotect 恢复严格模式目录 ACL；
;       并注册资源管理器右键扫描（目录/驱动器 -> UI --scan 参数）。

#define MyAppName "群星终端安全软件"
#define MyAppNameEn "StarlingsEndpointSecurity"
#define MyAppVersion "1.0.0"
#define MyAppBuild "1002"
#define MyAppPublisher "Jianron Labs (HaoKernel)"
#define MyAppURL "https://github.com/HaoKernel/StarlingsEndpointSecurity"
#define MyAppExeName "StarlingsEndpointSecurity.exe"
#define SvcExeName "StarlingsEndpointSecuritySvc.exe"
#define SourceDir "..\build\payload"

[Setup]
AppId={{8F3C6D52-4B9A-4C1E-9A77-2D5E1F0B6C31}
AppName={#MyAppName} {#MyAppNameEn}
AppVersion={#MyAppVersion}.{#MyAppBuild}
AppVerName={#MyAppName} build {#MyAppBuild}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppNameEn}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
AllowNoIcons=yes
OutputDir=..\build\installer\Release
OutputBaseFilename=StarlingsEndpointSecuritySetup
SetupIconFile=..\assets\shield.ico
UninstallDisplayIcon={app}\assets\shield.ico
UninstallDisplayName={#MyAppName} build {#MyAppBuild}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
VersionInfoVersion={#MyAppVersion}.{#MyAppBuild}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} build {#MyAppBuild} 安装程序
VersionInfoProductName={#MyAppNameEn}

[Languages]
Name: "chs"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "其他快捷方式:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\shield.ico"; Comment: "{#MyAppName} build {#MyAppBuild}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\shield.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#SvcExeName}"; Parameters: "--install"; Flags: runhidden waituntilterminated; StatusMsg: "正在注册主服务与守护服务..."

[UninstallRun]
Filename: "{app}\{#SvcExeName}"; Parameters: "--unprotect"; Flags: runhidden waituntilterminated; RunOnceId: "StarlingsUnprotectDirs"
Filename: "{app}\{#SvcExeName}"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "StarlingsUninstallServices"

[Registry]
; 资源管理器右键扫描：目录与驱动器 -> 启动 UI 并自动执行 --scan。
; uninsdeletekey 仅移除安装时创建的 StarlingsScan 键，不影响系统原有项。
Root: HKCR; Subkey: "Directory\shell\StarlingsScan"; ValueType: string; ValueData: "用群星终端安全扫描"; Flags: uninsdeletekey
Root: HKCR; Subkey: "Directory\shell\StarlingsScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\assets\shield.ico"
Root: HKCR; Subkey: "Directory\shell\StarlingsScan\command"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"" --scan ""%1"""
Root: HKCR; Subkey: "Drive\shell\StarlingsScan"; ValueType: string; ValueData: "用群星终端安全扫描"; Flags: uninsdeletekey
Root: HKCR; Subkey: "Drive\shell\StarlingsScan"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\assets\shield.ico"
Root: HKCR; Subkey: "Drive\shell\StarlingsScan\command"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"" --scan ""%1"""

[Code]
// 升级安装前先恢复目录 ACL 并移除旧服务，避免严格模式 DACL 阻挡文件复制；
// 服务卸载逻辑内部会写入维护标记，阻止守护进程在升级期间反复拉起服务。
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  OldSvc: String;
  ResultCode: Integer;
begin
  Result := '';
  OldSvc := ExpandConstant('{app}\{#SvcExeName}');
  if FileExists(OldSvc) then
  begin
    Exec(OldSvc, '--unprotect', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if not Exec(OldSvc, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
      Result := '无法暂停旧版服务，请以管理员身份重试安装。';
    end;
  end;
end;
