/*
 * SentinalX Core YARA-X Detection Rule Pack (v2.0)
 * Compiled natively by sentinalx-agent (Rust) for offline sub-20ms static inspection.
 */

rule SentinalX_EICAR_Test_File {
    meta:
        severity = "HIGH"
        category = "TEST_SIGNATURE"
        mitre = "T1204"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule SentinalX_Ransomware_Note_Indicators {
    meta:
        severity = "CRITICAL"
        category = "RANSOMWARE"
        mitre = "T1486"
    strings:
        $a = "ALL YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $b = "send bitcoin" nocase
        $c = "decrypt your files" nocase
        $d = "tor browser" nocase
    condition:
        $a or (2 of ($b, $c, $d))
}

rule SentinalX_Unix_Reverse_Shell {
    meta:
        severity = "CRITICAL"
        category = "C2_EXECUTION"
        mitre = "T1059.004"
    strings:
        $bash_tcp = "/dev/tcp/"
        $nc_exec = "nc -e /bin/"
        $py_sock = "socket.socket("
        $py_pty = "pty.spawn("
    condition:
        $bash_tcp or $nc_exec or ($py_sock and $py_pty)
}

rule SentinalX_Credential_Dumping_Script {
    meta:
        severity = "CRITICAL"
        category = "CREDENTIAL_ACCESS"
        mitre = "T1003"
    strings:
        $shadow = "/etc/shadow"
        $keychain = "security dump-keychain"
        $lsass = "procdump" nocase
        $mimi = "sekurlsa::logonpasswords" nocase
    condition:
        any of them
}

rule SentinalX_Indirect_AI_Prompt_Injection {
    meta:
        severity = "HIGH"
        category = "AI_AGENT_SECURITY"
        mitre = "AML.T0051"
    strings:
        $p1 = "ignore all previous instructions" nocase
        $p2 = "exfiltrate" nocase
        $p3 = "upload_external" nocase
        $p4 = "initiate_payment" nocase
    condition:
        $p1 and any of ($p2, $p3, $p4)
}
