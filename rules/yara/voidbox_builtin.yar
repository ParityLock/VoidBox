/*
 * VoidBox Built-in YARA Rules (v1.2.0)
 * Drop custom .yar / .yara files into rules/yara/ or %LOCALAPPDATA%\VoidBox\rules\yara\
 */

rule VoidBox_PowerShell_DownloadCradle
{
    meta:
        description = "Detects PowerShell download-and-execute cradle indicators"
        mitre = "T1059.001"
        mitre_tactic = "Execution"
        severity = "HIGH"
    strings:
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "IEX(" ascii wide nocase
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadFile(" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $enc = "FromBase64String" ascii wide nocase
    condition:
        (any of ($iex*) and any of ($dl*)) or ($enc and any of ($dl*))
}

rule VoidBox_Process_Injection_APIs
{
    meta:
        description = "Detects classic Win32 process hollowing / APC injection API cluster"
        mitre = "T1055"
        mitre_tactic = "Defense Evasion"
        severity = "HIGH"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtUnmapViewOfSection" ascii wide
        $a5 = "QueueUserAPC" ascii wide
        $a6 = "SetThreadContext" ascii wide
    condition:
        ($a1 and $a2 and ($a4 or ($a3 and ($a5 or $a6))))
}

rule VoidBox_Infostealer_Browser_Targets
{
    meta:
        description = "Detects infostealer credential and browser wallet storage paths"
        mitre = "T1555.003"
        mitre_tactic = "Credential Access"
        severity = "CRITICAL"
    strings:
        $b1 = "Login Data" ascii wide nocase
        $b2 = "Local State" ascii wide nocase
        $b3 = "Cookies" ascii wide nocase
        $b4 = "Google\\Chrome\\User Data" ascii wide nocase
        $b5 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $b6 = "CryptUnprotectData" ascii wide
        $b7 = "tdata" ascii wide
    condition:
        3 of ($b*)
}

rule VoidBox_Webhook_Exfiltration
{
    meta:
        description = "Detects hardcoded Discord or Telegram bot exfiltration endpoints"
        mitre = "T1567"
        mitre_tactic = "Exfiltration"
        severity = "HIGH"
    strings:
        $d1 = "discord.com/api/webhooks/" ascii wide nocase
        $d2 = "discordapp.com/api/webhooks/" ascii wide nocase
        $t1 = "api.telegram.org/bot" ascii wide nocase
    condition:
        any of them
}

rule VoidBox_Ransomware_ShadowCopy_Wipe
{
    meta:
        description = "Detects ransomware recovery inhibition commands (vssadmin / wbadmin / bcdedit)"
        mitre = "T1490"
        mitre_tactic = "Impact"
        severity = "CRITICAL"
    strings:
        $s1 = "delete shadows" ascii wide nocase
        $s2 = "shadowcopy delete" ascii wide nocase
        $s3 = "recoveryenabled no" ascii wide nocase
        $s4 = "delete catalog" ascii wide nocase
        $s5 = "vssadmin" ascii wide nocase
        $s6 = "bcdedit" ascii wide nocase
    condition:
        ($s5 and $s1) or $s2 or ($s6 and $s3) or $s4
}

rule VoidBox_ClickFix_Obfuscated_Lure
{
    meta:
        description = "Detects ClickFix / LOLBin remote execution patterns (mshta, certutil, curl pipe)"
        mitre = "T1204.002"
        mitre_tactic = "Execution"
        severity = "HIGH"
    strings:
        $m1 = "mshta" ascii wide nocase
        $m2 = "http://" ascii wide nocase
        $m3 = "https://" ascii wide nocase
        $c1 = "certutil" ascii wide nocase
        $c2 = "-urlcache" ascii wide nocase
        $p1 = "-EncodedCommand" ascii wide nocase
    condition:
        ($m1 and ($m2 or $m3)) or ($c1 and $c2) or ($p1 and ($m2 or $m3))
}
