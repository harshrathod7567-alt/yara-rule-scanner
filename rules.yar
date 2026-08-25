rule Suspicious_Strings
{
    meta:
        description = "Detects common suspicious strings often found in malware"
        author = "Your Name"

    strings:
        $s1 = "cmd.exe /c" nocase
        $s2 = "powershell -enc" nocase
        $s3 = "reg add HKEY" nocase
        $s4 = "DownloadString" nocase
        $s5 = "eval(base64_decode" nocase

    condition:
        any of them
}
