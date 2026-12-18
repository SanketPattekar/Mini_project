rule EICAR_Test_File
{
    meta:
        description = "The standard EICAR antivirus test string (harmless, used for testing)"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e
}

rule Suspicious_PowerShell_Words
{
    meta:
        description = "Contains words often used to download and run hidden code"
    strings:
        $a = "DownloadString" nocase
        $b = "Invoke-Expression" nocase
        $c = "-EncodedCommand" nocase
        $d = "FromBase64String" nocase
        $e = "Invoke-WebRequest" nocase
        $f = " -enc " nocase
        $g = "| iex" nocase
    condition:
        any of them
}

rule Suspicious_Download_And_Run_Commands
{
    meta:
        description = "Contains Windows commands often abused to download or hide payloads"
    strings:
        $a = "certutil -urlcache" nocase
        $b = "bitsadmin /transfer" nocase
        $c = "mshta http" nocase
        $d = "regsvr32 /s /n /u /i:http" nocase
    condition:
        any of them
}

rule Suspicious_Script_Obfuscation
{
    meta:
        description = "Contains dynamic code evaluation or script host execution patterns often used to hide payloads"
    strings:
        $a = "eval(atob(" nocase
        $b = "WScript.Shell" nocase
        $c = "String.fromCharCode" nocase
        $d = "ShellExecute" nocase
    condition:
        any of them
}

rule Credential_Harvesting_Exfil
{
    meta:
        description = "Contains bot or webhook endpoints frequently abused to exfiltrate stolen credentials"
    strings:
        $a = "api.telegram.org/bot" nocase
        $b = "discord.com/api/webhooks" nocase
        $c = "discordapp.com/api/webhooks" nocase
    condition:
        any of them
}

rule Suspicious_Shell_Reverse_Command
{
    meta:
        description = "Contains interactive reverse-shell or piped remote execution commands"
    strings:
        $a = "/dev/tcp/"
        $b = "bash -i >"
        $c = "nc -e "
        $d = "| sh"
    condition:
        any of them
}

rule Cryptominer_Stratum_Indicator
{
    meta:
        description = "Contains cryptocurrency mining pool or miner client indicators"
    strings:
        $a = "stratum+tcp://" nocase
        $b = "xmrig" nocase
        $c = "coinhive" nocase
        $d = "cryptonight" nocase
    condition:
        any of them
}

