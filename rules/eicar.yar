// EICAR 标准反病毒测试规则（用于验证 YARA 编译与命中链路，非真实恶意样本）
// 参考 PYAS Engine/Heuristic/Rules_General_A1.yar 的命名思路：标签_平台_家族
rule EICAR_Test_File
{
    meta:
        description = "EICAR standard antivirus test string"
        threat_level = "test"
        family = "EICAR"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
