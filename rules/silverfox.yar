// 银狐木马（Silver Fox）补充 YARA 规则。
// 与 av_heuristic.cpp 的评分启发互补：YARA 命中直接判定 malicious，启发分作为附加证据展示。
// 规则尽量要求多个强特征同时出现，避免误伤正常脚本与文档。

rule SilverFox_PS_Encoded_Stager
{
    meta:
        description = "Silver Fox style encoded PowerShell download/execute stager"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $enc1 = "-EncodedCommand" nocase ascii wide
        $enc2 = "FromBase64String" nocase ascii wide
        $enc3 = "-enc " nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadFile" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $dl5 = "Start-BitsTransfer" nocase ascii wide
        $ex1 = "Invoke-Expression" nocase ascii wide
        $ex2 = "IEX " nocase ascii wide
        $hid1 = "-WindowStyle Hidden" nocase ascii wide
        $hid2 = "-w hidden" nocase ascii wide
        $byp = "Bypass" nocase ascii wide
        $mem1 = "Reflection.Assembly" nocase ascii wide
        $mem2 = "VirtualAlloc" nocase ascii wide
        $amsi = "amsi" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 3MB and
        (
            (($enc1 or $enc2) and 1 of ($dl*) and 1 of ($ex*)) or
            ($enc3 and 1 of ($dl*) and 1 of ($hid*)) or
            (1 of ($dl*) and 1 of ($ex*) and 1 of ($hid*) and 1 of ($byp)) or
            ($enc1 and 1 of ($mem*) and 1 of ($hid*)) or
            ($amsi and 1 of ($dl*) and 1 of ($ex*))
        )
}

rule SilverFox_DefenseEvasion_Script
{
    meta:
        description = "Script attempts to disable security products or destroy forensic data"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $a1 = "Set-MpPreference" nocase ascii wide
        $a2 = "Add-MpPreference" nocase ascii wide
        $a3 = "DisableRealtimeMonitoring" nocase ascii wide
        $a4 = "DisableAntiSpyware" nocase ascii wide
        $b1 = "vssadmin delete shadows" nocase ascii wide
        $b2 = "wevtutil cl" nocase ascii wide
        $b3 = "bcdedit /set" nocase ascii wide
        $b4 = "netsh advfirewall set" nocase ascii wide
        $b5 = "wbadmin delete catalog" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 2MB and
        (2 of ($a*) or 2 of ($b*) or (1 of ($a*) and 1 of ($b*)))
}

rule SilverFox_LNK_LOLBin
{
    meta:
        description = "LNK shortcut invoking script host or LOLBin with suspicious arguments"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $lol1 = "powershell" nocase wide ascii
        $lol2 = "pwsh" nocase wide ascii
        $lol3 = "mshta" nocase wide ascii
        $lol4 = "rundll32" nocase wide ascii
        $lol5 = "regsvr32" nocase wide ascii
        $lol6 = "wscript" nocase wide ascii
        $lol7 = "cscript" nocase wide ascii
        $lol8 = "certutil" nocase wide ascii
        $lol9 = "bitsadmin" nocase wide ascii
        $arg1 = "-enc" nocase wide ascii
        $arg2 = "FromBase64String" nocase wide ascii
        $arg3 = "javascript:" nocase wide ascii
        $arg4 = "vbscript:" nocase wide ascii
        $arg5 = "http://" nocase wide ascii
        $arg6 = "https://" nocase wide ascii
        $arg7 = "scrobj.dll" nocase wide ascii
        $arg8 = "-WindowStyle Hidden" nocase wide ascii
        $arg9 = "DownloadString" nocase wide ascii
    condition:
        uint32(0) == 0x0000004C and filesize < 1MB and 1 of ($lol*) and 1 of ($arg*)
}

rule SilverFox_Office_Macro_Dropper
{
    meta:
        description = "Office document with VBA macro and auto-execution/dropper APIs"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $vba = "vbaProject.bin" nocase ascii
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Document_Open" nocase ascii wide
        $auto3 = "Workbook_Open" nocase ascii wide
        $api1 = "WScript.Shell" nocase ascii wide
        $api2 = "CreateObject" nocase ascii wide
        $api3 = "powershell" nocase ascii wide
        $api4 = "mshta" nocase ascii wide
        $api5 = "URLDownloadToFile" nocase ascii wide
        $api6 = "ADODB.Stream" nocase ascii wide
    condition:
        uint32(0) == 0x04034B50 and filesize < 16MB and $vba and 1 of ($auto*) and 2 of ($api*)
}

rule SilverFox_Lure_Document_With_Execution
{
    meta:
        description = "Tax/finance themed document or script containing multiple execution indicators"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $l1 = "税务稽查" nocase
        $l2 = "金税四期" nocase
        $l3 = "电子税务局" nocase
        $l4 = "补贴名单" nocase
        $l5 = "退税" nocase
        $l6 = "个人所得税" nocase
        $l7 = "发票" nocase
        $l8 = "工资表" nocase
        $m1 = "powershell" nocase ascii wide
        $m2 = "mshta" nocase ascii wide
        $m3 = "FromBase64String" nocase ascii wide
        $m4 = "schtasks" nocase ascii wide
        $m5 = "CurrentVersion\\Run" nocase ascii wide
        $m6 = "WScript.Shell" nocase ascii wide
        $m7 = "CreateObject" nocase ascii wide
        $m8 = "DownloadString" nocase ascii wide
        $m9 = "cmd.exe /c" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 6MB and 2 of ($l*) and 2 of ($m*)
}

rule SilverFox_Strong_Command_Fragment
{
    meta:
        description = "Embedded strong Silver Fox style command fragment with evasion flags"
        family = "SilverFox"
        threat_level = "high"
    strings:
        $c1 = "powershell -enc" nocase ascii wide
        $c2 = "powershell.exe -enc" nocase ascii wide
        $c3 = "powershell -encodedcommand" nocase ascii wide
        $c4 = "powershell -w hidden" nocase ascii wide
        $c5 = "powershell -windowstyle hidden" nocase ascii wide
        $c6 = "mshta http" nocase ascii wide
        $c7 = "mshta javascript:" nocase ascii wide
        $c8 = "regsvr32 /s /i:http" nocase ascii wide
        $c9 = "certutil -urlcache" nocase ascii wide
        $c10 = "bitsadmin /transfer" nocase ascii wide
        $c11 = "wmic process call create" nocase ascii wide
        $c12 = "vssadmin delete shadows" nocase ascii wide
        $c13 = "rundll32 javascript:" nocase ascii wide
        $p1 = "bypass" nocase ascii wide
        $p2 = "hidden" nocase ascii wide
        $p3 = "frombase64string" nocase ascii wide
        $p4 = "downloadstring" nocase ascii wide
        $p5 = "scrobj.dll" nocase ascii wide
        $p6 = "http://" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 4MB and 1 of ($c*) and 1 of ($p*)
}

rule SilverFox_Sideload_UserWritable
{
    meta:
        description = "Script/LNK/command referencing user-writable directories with LOLBin execution"
        family = "SilverFox"
        threat_level = "medium"
    strings:
        $p1 = "\\AppData\\" nocase ascii wide
        $p2 = "\\Users\\Public\\" nocase ascii wide
        $p3 = "\\ProgramData\\" nocase ascii wide
        $p4 = "\\Temp\\" nocase ascii wide
        $l1 = "rundll32" nocase ascii wide
        $l2 = "regsvr32" nocase ascii wide
        $l3 = "scrobj.dll" nocase ascii wide
        $l4 = "javascript:" nocase ascii wide
        $l5 = "mshta" nocase ascii wide
        $l6 = "wscript" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 2MB and 2 of ($p*) and 1 of ($l*)
}
