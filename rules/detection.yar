/*
    Wardline detection rules.

    These rules are allowed to flag a file. Keep them specific: every rule
    here was checked against a clean Windows install for false positives.
    meta.severity:  critical -> reported as a threat
                    high     -> reported as suspicious (user decides)
    Broad "capability" rules (anti-debug, packers, imports) live in
    traits.yar and only inform the risk score and Deep Analysis.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file (harmless, used to test antivirus)"
        severity = "critical"
        family = "Test file"
    strings:
        $a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $a at 0 or (filesize < 256 and $a)
}

rule Mimikatz_Credential_Dumper
{
    meta:
        description = "Mimikatz credential-dumping tool"
        severity = "critical"
        family = "Credential theft"
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "gentilkiwi" ascii wide
        $c = "mimikatz" ascii wide nocase
        $d = "lsadump::sam" ascii wide nocase
        $e = "kerberos::golden" ascii wide nocase
    condition:
        2 of them
}

rule PowerShell_Reverse_Shell
{
    meta:
        description = "PowerShell reverse shell: opens a TCP connection and runs received commands"
        severity = "critical"
        family = "Remote access"
    strings:
        $tcp = "Net.Sockets.TCPClient" ascii wide nocase
        $stream = "GetStream()" ascii wide nocase
        $iex1 = "iex" ascii wide nocase
        $iex2 = "Invoke-Expression" ascii wide nocase
        $read = ".Read(" ascii wide nocase
    condition:
        filesize < 2MB and $tcp and $stream and $read and ($iex1 or $iex2)
}

rule Ransomware_Shadow_Copy_Wipe
{
    meta:
        description = "Deletes Windows shadow copies / disables recovery, typical of ransomware"
        severity = "critical"
        family = "Ransomware behaviour"
    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase ascii wide
        $v2 = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $v3 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ nocase ascii wide
        $v4 = /wbadmin(\.exe)?\s+delete\s+catalog/ nocase ascii wide
        $note1 = "your files have been encrypted" nocase ascii wide
        $note2 = "files are encrypted" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = ".onion" nocase ascii wide
    condition:
        (2 of ($v*)) or (1 of ($v*) and 1 of ($note*) and 1 of ($pay*))
}

rule Script_Download_And_Execute
{
    meta:
        description = "Script downloads code from the internet and runs it straight away"
        severity = "high"
        family = "Downloader"
    strings:
        $iex1 = /\b(iex|Invoke-Expression)\b/ nocase ascii wide
        $dl1 = "DownloadString(" nocase ascii wide
        $dl2 = "DownloadData(" nocase ascii wide
        $dl3 = /\b(Invoke-WebRequest|iwr|irm|Invoke-RestMethod)\b[^\r\n]{0,200}\|\s*(iex|Invoke-Expression)/ nocase ascii wide
        $net = "Net.WebClient" nocase ascii wide
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and
        ($dl3 or ($iex1 and $net and ($dl1 or $dl2)))
}

rule PowerShell_Hidden_Encoded_Command
{
    meta:
        description = "Launches PowerShell hidden with a base64-encoded command (a common way to hide malicious code)"
        severity = "high"
        family = "Obfuscated script"
    strings:
        $ps = "powershell" nocase ascii wide
        $h = /-(w|win|window|windowstyle)\s+(h|hid|hidden)\b/ nocase ascii wide
        $e = /\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
    condition:
        filesize < 5MB and $ps and $h and $e
}

rule Defender_Tampering
{
    meta:
        description = "Tries to switch off Microsoft Defender protection"
        severity = "high"
        family = "Defense evasion"
    strings:
        $a = /Set-MpPreference\s+[^\r\n]{0,80}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+(\$true|1)/ nocase ascii wide
        $b = /Add-MpPreference\s+-ExclusionPath\s+["']?[A-Z]:\\["']?(\s|$)/ nocase ascii wide
        $c = /reg(\.exe)?\s+add\s+[^\r\n]{0,120}Windows Defender[^\r\n]{0,80}DisableAntiSpyware[^\r\n]{0,40}\/d\s+1/ nocase ascii wide
    condition:
        filesize < 10MB and any of them
}

rule AMSI_Bypass
{
    meta:
        description = "Disables the Windows Antimalware Scan Interface so other code can run unseen"
        severity = "high"
        family = "Defense evasion"
    strings:
        $a = "amsiInitFailed" ascii wide nocase
        $b = "AmsiUtils" ascii wide nocase
        $c = "AmsiScanBuffer" ascii wide
        $patch = "VirtualProtect" ascii wide
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and (($a and $b) or ($c and $patch))
}

rule Browser_Credential_Stealer
{
    meta:
        description = "Collects saved browser passwords / cookies and sends them out (infostealer)"
        severity = "high"
        family = "Infostealer"
    strings:
        $b1 = "\\Login Data" ascii wide
        $b2 = "\\Local State" ascii wide
        $b3 = "encrypted_key" ascii wide
        $b4 = "\\Network\\Cookies" ascii wide
        $x1 = "api.telegram.org/bot" ascii wide nocase
        $x2 = "discord.com/api/webhooks" ascii wide nocase
        $x3 = "discordapp.com/api/webhooks" ascii wide nocase
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "\\Exodus\\" ascii wide nocase
    condition:
        filesize < 50MB and 3 of ($b*) and (1 of ($x*) or 1 of ($w*))
}

rule Discord_Token_Grabber
{
    meta:
        description = "Steals Discord login tokens"
        severity = "high"
        family = "Infostealer"
    strings:
        $a = "Local Storage\\leveldb" ascii wide nocase
        $b = /\[\\w-\]\{24\}\\\.\[\\w-\]\{6\}\\\.\[\\w-\]\{27\}/ ascii wide
        $c = "dQw4w9WgXcQ:" ascii wide
        $hook = "/api/webhooks/" ascii wide nocase
    condition:
        filesize < 50MB and $a and ($b or $c) and $hook
}

rule Crypto_Miner
{
    meta:
        description = "Cryptocurrency miner (uses your CPU to mine for someone else)"
        severity = "high"
        family = "Coin miner"
    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $m1 = "xmrig" ascii wide nocase
        $m2 = "randomx" ascii wide nocase
        $m3 = "--donate-level" ascii wide
        $m4 = "cryptonight" ascii wide nocase
    condition:
        1 of ($s*) and 2 of ($m*)
}

rule Malicious_Shortcut
{
    meta:
        description = "Windows shortcut (.lnk) that secretly runs PowerShell, mshta or a hidden command"
        severity = "high"
        family = "Malicious shortcut"
    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "mshta" ascii wide nocase
        $p3 = "cmd.exe /c" ascii wide nocase
        $p4 = "cmd /c" ascii wide nocase
        $h1 = "-w hidden" ascii wide nocase
        $h2 = "-windowstyle hidden" ascii wide nocase
        $h3 = "http" ascii wide nocase
        $h4 = "frombase64string" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 1MB and 1 of ($p*) and 1 of ($h*)
}

rule HTA_Script_Launcher
{
    meta:
        description = "HTML application that runs PowerShell or shell commands"
        severity = "high"
        family = "Script dropper"
    strings:
        $hta1 = "<hta:application" ascii wide nocase
        $hta2 = "<script" ascii wide nocase
        $r1 = "WScript.Shell" ascii wide nocase
        $r2 = "ShellExecute" ascii wide nocase
        $c1 = "powershell" ascii wide nocase
        $c2 = "cmd.exe" ascii wide nocase
        $c3 = "http" ascii wide nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and 1 of ($hta*) and 1 of ($r*) and 2 of ($c*)
}

rule Office_Macro_Downloader
{
    meta:
        description = "Office macro that runs automatically and downloads or launches programs"
        severity = "high"
        family = "Macro dropper"
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $x1 = "URLDownloadToFile" ascii wide nocase
        $x2 = "MSXML2.XMLHTTP" ascii wide nocase
        $x3 = "WScript.Shell" ascii wide nocase
        $x4 = "Shell(" ascii wide nocase
        $x5 = "powershell" ascii wide nocase
    condition:
        filesize < 30MB and 1 of ($auto*) and 2 of ($x*)
}
