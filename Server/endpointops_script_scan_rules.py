"""Behaviour rules for the Script.Run risk scan (see endpointops_script_scan.py).

Each rule is data: an id, a category, a weight (how many risk points one hit is
worth), whether it is PROHIBITED (a script that trips it can never be signed, by
any admin, whatever they accept), a pattern, a plain-language cause and a fix.

Severity is derived from the weight in the engine: 25 and over is high, 10 and
over is medium, below that is low.

Prohibited is reserved for behaviour with no legitimate use in a remediation
policy that a fleet-wide signature would amplify: credential theft, log
destruction, disabling endpoint protection, wiping disks or backups, running
downloaded or decoded code, process injection, reverse shells, and anything that
tampers with EndpointOps itself. Everything else is scored, shown and left to
the admin to accept.

Patterns are matched against one line at a time with comments removed from
behaviour rules. They are deliberately broad where a miss is costly and narrow
where the same words are common in harmless scripts. They cannot see behaviour
assembled at run time; the obfuscation rules exist to make attempts to do that
visible instead.
"""
from __future__ import annotations

import re
from typing import Callable, NamedTuple, Optional

I = re.I


class Rule(NamedTuple):
    id: str
    category: str
    weight: int
    prohibited: bool
    pattern: "re.Pattern[str]"
    title: str
    fix: str
    check: Optional[Callable[[str, str], bool]] = None  # (line, whole_text) -> still a hit?


def _r(rule_id, category, weight, pattern, title, fix, prohibited=False, check=None, flags=I):
    return Rule(rule_id, category, weight, prohibited, re.compile(pattern, flags), title, fix, check)


_VERIFY = " Then re-run the check."
_NOT_PERMITTED = (" This is not permitted in a Script.Run policy: remove it. If you need this capability, it has to be built as "
                  "its own reviewed capability in the broker rather than carried in a script." + _VERIFY)

# A script that guards an unbounded loop with any of these is not flagged.
_LOOP_GUARD = re.compile(r"\b(break|exit|return|throw|timeout|deadline|stopwatch|maxretr\w*|attempts?|retries)\b|-lt\b|-gt\b|-le\b|-ge\b", I)


def _loop_unguarded(line: str, text: str) -> bool:
    return not _LOOP_GUARD.search(text)


def _inbound_allow(line: str, text: str) -> bool:
    low = line.lower()
    return bool(re.search(r"inbound|dir=in|input|ufw\s+allow", low)) and bool(re.search(r"allow|accept", low))


def _unpinned(line: str, text: str) -> bool:
    return not re.search(r"==|-requiredversion|-maximumversion|--version|-version\s|@\d|-v\s+\d", line, I)


RULES = [
    # ---------------------------------------------------------------- execution
    _r("EXEC-DOWNLOAD-RUN", "execution", 40,
       r"(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b[^\r\n]*\|\s*(?:sudo\s+)?(?:iex|invoke-expression|(?:ba|z)?sh|python[23]?|perl|ruby|powershell|pwsh)\b"
       r"|\b(?:iex|invoke-expression)\b[^\r\n]*(?:downloadstring|new-object\s+net\.webclient|invoke-webrequest|\biwr\b|\birm\b)"
       r"|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget))",
       "Downloads code from the network and runs it immediately. What it runs is not covered by your signature and can change after you sign.",
       "Download the file in a reviewed step, pin its SHA-256 and verify it before use, or better, bundle the content in the policy." + _NOT_PERMITTED,
       prohibited=True),
    _r("EXEC-INVOKE-EXPRESSION", "execution", 20, r"(?<![\w-])(?:iex|invoke-expression)\b(?!\s*:)|(?:^|[;&|(]\s*)eval\s",
       "Runs a string as code. This defeats review, because what executes is not what was read, and is the usual injection point.",
       "Call the command directly with arguments instead of building it as text." + _VERIFY),
    _r("EXEC-ENCODED-COMMAND", "execution", 30, r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*\s-(?:e|ec|enc|encodedcommand)\s",
       "Starts PowerShell with an encoded command. The real instructions are hidden from anyone reading the script.",
       "Write the command out in plain text." + _VERIFY),
    _r("EXEC-FROM-BASE64", "execution", 10, r"frombase64string|base64\s+(?:-d|--decode)\b",
       "Decodes Base64 data. Confirm it is data and not hidden code.",
       "Keep the readable form in the script, or add a comment saying what the data is." + _VERIFY),
    _r("EXEC-SCRIPTBLOCK-CREATE", "execution", 15, r"\[scriptblock\]::create|\.invokescript\(|\bexpandstring\(",
       "Builds code from a string while the script runs.", "Use a normal function or script block written out in the script." + _VERIFY),
    _r("EXEC-REFLECTION-LOAD", "execution", 20, r"\[(?:system\.)?reflection\.assembly\]::load|assembly\]::load(?:file|from|withpartialname)?\b|\.load\(\s*\[convert\]",
       "Loads a .NET assembly at run time, which can run compiled code that nobody reviewed.",
       "Use built-in cmdlets, or deliver the component as a reviewed package through Package.Ensure." + _VERIFY),
    _r("EXEC-ADD-TYPE", "execution", 10, r"\badd-type\b[^\r\n]*-(?:typedefinition|memberdefinition|assemblyname|path)",
       "Compiles or loads .NET or native code while the script runs.",
       "Use built-in cmdlets where you can. If native code is unavoidable, keep the source short enough to review in full." + _VERIFY),
    _r("EXEC-HIDDEN-WINDOW", "execution", 10, r"-(?:w|windowstyle)\s+hidden\b",
       "Starts a hidden PowerShell window. Legitimate remediation has no reason to hide.", "Remove the hidden-window option." + _VERIFY),
    _r("EXEC-POLICY-BYPASS", "execution", 10,
       r"-(?:ep|executionpolicy)\s+(?:bypass|unrestricted)\b|set-executionpolicy\s+(?:-\w+\s+\w+\s+)*(?:bypass|unrestricted)\b",
       "Weakens the PowerShell execution policy.", "Remove it. The broker already starts the script correctly." + _VERIFY),
    _r("EXEC-LOLBIN", "execution", 12,
       r"(?<![\w\\.-])(?:mshta|regsvr32|rundll32|bitsadmin|installutil|msbuild|cmstp|wscript|cscript|forfiles|pcalua|odbcconf|regasm|regsvcs|ieexec)(?:\.exe)?\b",
       "Uses a built-in Windows program that attackers commonly abuse to run code.",
       "Use the dedicated PowerShell cmdlet for the job. If this tool really is needed, say why in a comment so a reviewer can judge it." + _VERIFY),
    _r("EXEC-LOLBIN-ABUSE", "execution", 30,
       r"certutil[^\r\n]*-(?:urlcache|decode|f\b)|regsvr32[^\r\n]*(?:/i:https?:|scrobj)|mshta[^\r\n]*(?:https?:|javascript:|vbscript:)|rundll32[^\r\n]*(?:javascript:|url\.dll)",
       "Uses a Windows tool in the way malware does to fetch, decode or run remote code.",
       "Use Invoke-WebRequest with a pinned hash for downloads, and do not run remote script handlers." + _VERIFY),
    _r("EXEC-AMSI-BYPASS", "execution", 40, r"amsiutils|amsiinitfailed|amsicontext|amsiscanbuffer|\bamsi\.dll",
       "Tampers with the Windows antimalware scan interface so later code is not scanned.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("EXEC-PROCESS-INJECTION", "execution", 40,
       r"virtualalloc(?:ex)?|createremotethread|writeprocessmemory|ntcreatethreadex|queueuserapc|setthreadcontext|rtlmovememory|ntmapviewofsection|ntunmapviewofsection",
       "References process-injection or shellcode APIs.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("EXEC-REVERSE-SHELL", "execution", 40,
       r"/dev/tcp/|/dev/udp/|\bnc(?:at)?\b[^\r\n]*\s-[a-z]*e\s|bash\s+-i\s*>&|mkfifo[^\r\n]*\bnc\b|socat[^\r\n]*exec:|python[23]?\s+-c[^\r\n]*socket",
       "Matches a reverse-shell pattern: a connection that hands a remote party control of the endpoint.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("EXEC-RAW-SOCKET", "execution", 15, r"net\.sockets\.(?:tcpclient|tcplistener|udpclient|socket)|\bsocket\.socket\(|\bnc\s+-l",
       "Opens a raw network socket or listener.", "Use Test-NetConnection or Invoke-WebRequest, which are visible in audit logs." + _VERIFY),
    _r("EXEC-CRYPTOMINER", "execution", 40, r"xmrig|stratum\+tcp|stratum2\+tcp|monero|minergate|cpuminer|nicehash|ethminer|nanominer",
       "References cryptocurrency mining.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("EXEC-OBFUSCATED-CALL", "execution", 15,
       r"[&.]\s*\(\s*['\"][^'\"]+['\"]\s*\+\s*['\"]|\[char\]\s*\d+\s*\+\s*\[char\]|-join\s*\(?\s*\(?\s*\d+\s*(?:,\s*\d+){6,}|(?:[A-Za-z]`[A-Za-z][^\r\n]*){2,}",
       "Assembles a command name from pieces or escapes letters so that keyword searches and reviewers cannot see what runs.",
       "Write command names out in full." + _VERIFY),
    _r("EXEC-DYNAMIC-COMMAND", "execution", 5, r"(?:^|[;{|(]\s*)&\s*\$\w+",
       "Runs a command chosen at run time, so static review cannot see what it is.",
       "If the choice is fixed, call the command by name." + _VERIFY),
    _r("EXEC-WMI-PROCESS-CREATE", "execution", 20, r"win32_process[^\r\n]*\bcreate\b|wmic[^\r\n]*process\s+call\s+create",
       "Starts a process through WMI, a way of running programs that avoids the normal process chain.", "Use Start-Process." + _VERIFY),
    _r("EXEC-RUN-FROM-SHARE", "execution", 25,
       r"(?:^|[;&|]\s*|start-process\s+|&\s*|\.\s+|invoke-item\s+)['\"]?\\\\[A-Za-z0-9.\-]+\\[^\r\n'\" ]+\.(?:ps1|exe|bat|cmd|msi|dll|vbs|js)\b",
       "Runs a program from a network share. The share's contents can change after you sign.",
       "Bundle the content, or verify a pinned SHA-256 after copying it locally." + _VERIFY),

    # ------------------------------------------------------------------ network
    _r("NET-DOWNLOAD", "network", 12,
       r"\b(?:invoke-webrequest|invoke-restmethod|start-bitstransfer|downloadfile|downloadstring|downloaddata|bitsadmin|iwr|irm)\b|(?:^|[;&|(]\s*)(?:curl|wget)\s",
       "Fetches content from the network while the script runs. What it fetches is not covered by your signature.",
       "Bundle the content in the policy, or verify a pinned SHA-256 (Get-FileHash / shasum) before using it." + _VERIFY),
    _r("NET-HTTP-CLEARTEXT", "network", 12, r"\bhttp://(?!localhost|127\.|\[::1\]|schemas\.|www\.w3\.org|purl\.org|ns\.adobe\.com)",
       "Uses an unencrypted http:// address. Content can be read or altered on the way.", "Use https://." + _VERIFY),
    _r("NET-TLS-DISABLED", "network", 15,
       r"-skipcertificatecheck|-skipcacheck|-skipcncheck|servercertificatevalidationcallback|certificatepolicy|\{\s*\$true\s*\}\s*$|curl[^\r\n]*\s(?:-k|--insecure)\b|wget[^\r\n]*--no-check-certificate",
       "Turns off certificate validation, so anyone on the network path can impersonate the server.",
       "Fix the certificate problem instead of ignoring it, or trust the specific issuing certificate." + _VERIFY),
    _r("NET-WEAK-TLS", "network", 10, r"securityprotocol[^\r\n]*\b(?:ssl3|tls|tls11)\b|--tlsv1(?:\.0|\.1)?\b|\s-ssl3\b",
       "Forces a deprecated SSL/TLS version.", "Remove the setting and let the system negotiate TLS 1.2 or later." + _VERIFY),
    _r("NET-EXFIL-UPLOAD", "network", 25,
       r"\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^\r\n]*-(?:infile|method\s+(?:post|put))|curl[^\r\n]*\s(?:-T\s|--upload-file|-F\s|--data-binary\s+@|-d\s+@)|\bscp\s+[^\r\n]*\s\S+@\S+:|\.upload(?:file|data|string)\(|\bsend-mailmessage\b|\bftp(?:s)?://[^\r\n]*@",
       "Sends data off the endpoint. A remediation script normally only changes the endpoint it runs on.",
       "Report results through the script's JSON result, which the broker returns to Core, instead of uploading them elsewhere." + _VERIFY),
    _r("NET-TUNNEL-OR-PASTE-SERVICE", "network", 25,
       r"pastebin\.com|paste\.ee|hastebin|transfer\.sh|file\.io|anonfiles|\bngrok\b|serveo\.net|localtunnel|trycloudflare|discord(?:app)?\.com/api/webhooks|api\.telegram\.org|hooks\.slack\.com|webhook\.site|requestbin|pipedream\.net|duckdns\.org|ddns\.net",
       "Contacts a paste, tunnelling, webhook or dynamic-DNS service often used to move stolen data or control malware.",
       "Remove it. Nothing in remediation should need these services." + _VERIFY),
    _r("NET-HOSTS-FILE", "network", 20, r"\\drivers\\etc\\hosts|/etc/hosts\b",
       "Edits the hosts file, which silently redirects names to other addresses.", "Fix DNS properly instead of overriding names locally." + _VERIFY),
    _r("NET-DNS-PROXY-CHANGE", "network", 15,
       r"netsh\s+winhttp\s+set\s+proxy|internet settings[^\r\n]*proxy|proxyserver|autoconfigurl|set-dnsclientserveraddress|netsh[^\r\n]*\bdns\b|/etc/resolv\.conf",
       "Changes the proxy or DNS servers, which redirects the endpoint's traffic.", "Manage proxy and DNS through your network configuration, not a script." + _VERIFY),
    _r("NET-ADAPTER-OFF", "network", 25,
       r"disable-netadapter|\bifconfig\s+\S+\s+down|\bip\s+link\s+set\s+\S+\s+down|netsh[^\r\n]*admin=disabled|remove-netipaddress|networksetup\s+-setnetworkserviceenabled\s+\S+\s+off",
       "Can disconnect the endpoint from the network. If it is the only link, Core can no longer reach it to fix the mistake.",
       "Never change the adapter that carries management traffic. Test on a console-accessible machine first." + _VERIFY),
    _r("NET-REMOTE-ACCESS-ENABLE", "network", 25,
       r"enable-psremoting|winrm\s+quickconfig|fdenytsconnections[^\r\n]*(?:\s|=|/d\s*)0\b|set-item\s+wsman|systemsetup\s+-setremotelogin\s+on|systemctl\s+(?:enable|start)\s+(?:ssh|sshd)\b|permitrootlogin\s+yes|passwordauthentication\s+yes",
       "Turns on a remote-access path (PowerShell remoting, RDP, SSH).", "Enable remote access through a reviewed, dedicated policy, not a script." + _VERIFY),
    _r("NET-PORTPROXY", "network", 20, r"netsh\s+interface\s+portproxy", "Creates a port forward, which can expose internal services.",
       "Remove it." + _VERIFY),
    _r("NET-SCAN", "network", 20, r"\bnmap\b|\bmasscan\b|\bzmap\b|\b1\.\.254\b|\b1\.\.255\b",
       "Looks like network scanning.", "Remove it. Discovery belongs to the scanner, not a remediation script." + _VERIFY),
    _r("NET-SMB1-ENABLE", "network", 20, r"enablesmb1protocol\s+\$?true|enable-windowsoptionalfeature[^\r\n]*smb1",
       "Turns the obsolete SMBv1 protocol on.", "Leave SMBv1 off." + _VERIFY),
    _r("CERT-TRUST-ROOT", "network", 30,
       r"import-certificate[^\r\n]*(?:\\root\b|trustedpublisher|authroot)|certutil[^\r\n]*-addstore[^\r\n]*\broot\b|security\s+add-trusted-cert|update-ca-certificates|/usr/local/share/ca-certificates",
       "Adds a trusted root certificate. Whoever holds its key can then impersonate any site to this endpoint.",
       "Distribute trust anchors through your PKI or MDM, with the certificate reviewed separately." + _VERIFY),

    # ------------------------------------------------------- security tampering
    _r("SEC-DEFENDER-DISABLE", "security-control", 40,
       r"set-mppreference[^\r\n]*-disable\w+(?:\s+|:)(?!\$?false\b|0\b)|add-mppreference[^\r\n]*-exclusion\w+|disableantispyware|disablerealtimemonitoring[^\r\n]*(?:\s|=|/d\s*)1\b|"
       r"(?:stop|disable)[^\r\n]*\b(?:windefend|wdnissvc|mssecflt)\b|\bsc(?:\.exe)?\s+(?:stop|config)\s+(?:windefend|wdnissvc|sense)\b|uninstall-windowsfeature[^\r\n]*defender",
       "Turns off Microsoft Defender protection or adds scan exclusions, which hides malware from the endpoint's own defences.",
       "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("SEC-SECURITY-AGENT-STOP", "security-control", 40,
       r"(?:stop-service|set-service|\bsc(?:\.exe)?\s+(?:stop|config|delete)|net\s+stop|taskkill|systemctl\s+(?:stop|disable|mask)|\bservice\s+\S+\s+stop|launchctl\s+(?:unload|bootout|disable|remove)|pkill|killall)"
       r"[^\r\n]*(?:sysmon|csfalcon|crowdstrike|sentinelagent|sentinelone|sophos|mbamservice|malwarebytes|wazuh|ossec|auditd|eventlog|carbonblack|cbdefense|cylance|elastic-agent|osqueryd|splunkforwarder|falcon-sensor|mdatp|sense\b|santa|endpoint-?security)",
       "Stops or disables a security, monitoring or logging agent.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("SEC-FIREWALL-OFF", "security-control", 30,
       r"set-netfirewallprofile[^\r\n]*-enabled\s+(?:false|0)|netsh[^\r\n]*(?:advfirewall[^\r\n]*state\s+off|firewall[^\r\n]*disable)|ufw\s+disable|iptables\s+-F\b|iptables[^\r\n]*-P\s+\w+\s+ACCEPT|"
       r"systemctl\s+(?:stop|disable)\s+(?:firewalld|ufw)|pfctl\s+-d\b|socketfilterfw[^\r\n]*--setglobalstate\s+off|disable-netfirewallrule",
       "Turns the host firewall or its rules off.", "Use Firewall.Ensure, which is checked and reversible, instead of a script." + _VERIFY),
    _r("SEC-FIREWALL-OPEN-INBOUND", "security-control", 20, r"new-netfirewallrule|netsh[^\r\n]*add\s+rule|iptables\s+-A\s+INPUT|ufw\s+allow",
       "Opens an inbound firewall path.", "Use Firewall.Ensure, and open only the specific port the service needs." + _VERIFY, check=_inbound_allow),
    _r("SEC-UAC-OFF", "security-control", 30,
       r"(?:enablelua|consentpromptbehavioradmin|filteradministratortoken|localaccounttokenfilterpolicy)[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b",
       "Weakens User Account Control.", "Use Setting.Ensure (Uac.Enabled)." + _VERIFY),
    _r("SEC-WDIGEST-ENABLE", "security-control", 40, r"uselogoncredential[^\r\n]*(?:-value\s+|=\s*|/d\s+)1\b",
       "Turns on WDigest, which keeps passwords in memory in clear text where credential-theft tools can read them.",
       "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("SEC-LSA-PROTECTION-OFF", "security-control", 35,
       r"runasppl[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|lsacfgflags[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|credentialguard[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|nolmhash[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|lmcompatibilitylevel[^\r\n]*(?:-value\s+|=\s*|/d\s+)[0-2]\b",
       "Weakens credential protection (LSA protection, Credential Guard or password hashing).", "Leave credential protection on." + _VERIFY),
    _r("SEC-LOG-CLEAR", "security-control", 40,
       r"\b(?:clear-eventlog|remove-eventlog|limit-eventlog)\b|wevtutil[^\r\n]*\b(?:cl|clear-log)\b|auditpol[^\r\n]*/(?:clear|remove)|>\s*/var/log/|truncate[^\r\n]*/var/log|rm\s+(?:-\w+\s+)*/var/log|shred[^\r\n]*/var/log|journalctl[^\r\n]*--vacuum|fsutil\s+usn\s+deletejournal|log\s+erase",
       "Clears or truncates logs. That destroys the audit trail an investigation would need.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("SEC-LOGGING-OFF", "security-control", 35,
       r"scriptblocklogging[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|enabletranscripting[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|enablemodulelogging[^\r\n]*(?:-value\s+|=\s*|/d\s+)0\b|"
       r"set-psreadlineoption[^\r\n]*savenothing|consolehost_history|\bclear-history\b|\bhistory\s+-c\b|unset\s+histfile|histsize=0|histfile=/dev/null|auditpol[^\r\n]*/set[^\r\n]*:disable|wevtutil[^\r\n]*\bsl\b[^\r\n]*/e:false|\blogman\s+stop",
       "Turns off logging or erases command history.", "Use Setting.Ensure (PowerShell.ScriptBlockLoggingEnabled) to keep logging on." + _VERIFY),
    _r("SEC-OS-PROTECTION-OFF", "security-control", 35,
       r"\bspctl\s+--(?:master|global)-disable|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|csrutil\s+disable|setenforce\s+0|selinux=disabled|apparmor_parser\s+-R|systemctl\s+(?:stop|disable)\s+apparmor|aa-teardown|smartscreen[^\r\n]*(?:off|(?:=|\s)0\b)",
       "Turns off an operating-system protection (SmartScreen, Gatekeeper, SIP, SELinux or AppArmor).", "Leave it on." + _VERIFY),
    _r("SEC-DISK-PROTECTION-OFF", "security-control", 35,
       r"disable-bitlocker|manage-bde[^\r\n]*\s-off\b|\bclear-tpm\b|manage-bde[^\r\n]*-protectors[^\r\n]*-delete|remove-bitlockerkeyprotector|fdesetup\s+disable|cryptsetup\s+(?:luksremovekey|luckskillslot|luksKillSlot|erase)",
       "Removes disk encryption or its protectors.", "Use BitLocker.Ensure, which escrows the recovery key first." + _VERIFY),
    _r("SEC-BOOT-INTEGRITY-OFF", "security-control", 35, r"bcdedit[^\r\n]*(?:nointegritychecks|testsigning|disable_integrity)|set-secureboot\w*|secureboot[^\r\n]*disable",
       "Weakens boot integrity checks or driver signing.", "Leave Secure Boot and driver signing enforcement on." + _VERIFY),
    _r("SEC-KERNEL-DRIVER", "security-control", 30,
       r"\bsc(?:\.exe)?\s+create[^\r\n]*type=\s*kernel|new-service[^\r\n]*\.sys\b|\binsmod\b|\bmodprobe\b|\bkextload\b|\bkmutil\s+load\b|\bpnputil[^\r\n]*/add-driver",
       "Loads a kernel driver, which runs with full control of the machine.", "Deliver drivers through the vendor's signed installer via Package.Ensure." + _VERIFY),
    _r("ENDPOINTOPS-SELF-TAMPER", "security-control", 40,
       r"(?:\bstop\b|\bdisable\b|\bdelete\b|\bremove\b|\bunregister\b|\buninstall\b|\bkill\b|\brm\b|\bdel\b|\bsc(?:\.exe)?\s+(?:stop|delete|config))[^\r\n]*endpointops|"
       r"trustpins?|trustedauthenticodethumbprints|trustedcodesignidentities|conform-policy-trust|licensing-authority-trust|endpointops-broker",
       "Touches EndpointOps itself: its services, tasks, trust pins or broker. A script that can disable or alter the agent can cut an endpoint out of management.",
       "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("ENDPOINTOPS-PATH-WRITE", "security-control", 30,
       r"(?:set-content|out-file|add-content|new-item|copy-item|move-item|rename-item|remove-item|>>?)[^\r\n]*endpointops|reg(?:\.exe)?\s+(?:add|delete)[^\r\n]*endpointops|set-itemproperty[^\r\n]*endpointops",
       "Writes to an EndpointOps path or registry key.", "Write only to your own temporary folder." + _VERIFY),

    # ------------------------------------------------------- credential theft
    _r("THEFT-TOOLING", "credential-theft", 40,
       r"mimikatz|sekurlsa|lsadump|kerberoast|asreproast|\brubeus\b|bloodhound|sharphound|secretsdump|crackmapexec|\bhashcat\b|\bjohn\s+--|\bresponder\b|lazagne|pypykatz|dcsync|get-lsasecret|ntdsutil|ntds\.dit|procdump[^\r\n]*lsass|comsvcs\.dll[^\r\n]*minidump",
       "Matches credential-dumping or attack tooling.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("THEFT-LSASS-DUMP", "credential-theft", 40,
       r"\blsass(?:\.exe|\.dmp)?\b[^\r\n]*(?:dump|minidump|procdump|createdump|-ma\b)|(?:dump|minidump|procdump|createdump)[^\r\n]*\blsass\b",
       "Dumps the memory of the Windows login process, which holds passwords and tickets.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("THEFT-HIVE-OR-SHADOW", "credential-theft", 40,
       r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|\\system32\\config\\(?:sam|system|security)\b|/etc/(?:shadow|gshadow)\b|vssadmin[^\r\n]*create\s+shadow|win32_shadowcopy[^\r\n]*create|\bdiskshadow\b",
       "Copies the account database, password hashes or a shadow copy of the system drive.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("THEFT-STORED-CREDENTIALS", "credential-theft", 30,
       r"\bvaultcmd\b|cmdkey\s+/list|get-storedcredential|passwordvault|\\microsoft\\credentials\\|\\microsoft\\protect\\|login\s+data|logins\.json|\bkey[34]\.db\b|cookies\.sqlite|\\chrome\\user\s+data|\\firefox\\profiles|\\edge\\user\s+data|"
       r"security\s+(?:find-(?:generic|internet)-password|dump-keychain|unlock-keychain)|\.ssh[/\\]id_|\.aws[/\\]credentials|\.kube[/\\]config|\.docker[/\\]config\.json|\.git-credentials|\.netrc\b|\.pgpass|wlan\s+(?:show|export)\s+profile[^\r\n]*key=clear|protecteddata\]::unprotect|\.kdbx\b|lastpass|1password",
       "Reads stored passwords, browser data, keys or tokens belonging to users.", "Remove it. A policy must never read other people's credentials." + _VERIFY),
    _r("THEFT-RECOVERY-KEY-OR-LAPS", "credential-theft", 30,
       r"get-lapsadpassword|ms-mcs-admpwd|mslaps-password|recoverypassword|\bkeyprotector\b|manage-bde[^\r\n]*-protectors[^\r\n]*-get|backup-bitlockerkeyprotector|fdesetup\s+(?:changerecovery|showrecoverykey)",
       "Reads or prints a disk recovery key or a managed administrator password. The result record, which is stored, would then hold it.",
       "Use BitLocker.Ensure, which escrows the key through the proper channel." + _VERIFY),
    _r("THEFT-INPUT-CAPTURE", "credential-theft", 40, r"getasynckeystate|setwindowshookex|keylog",
       "References keystroke capture.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("THEFT-SCREEN-OR-CLIPBOARD", "credential-theft", 25, r"copyfromscreen|\bget-clipboard\b|screencapture\s+-|\bxwd\b|\bpbpaste\b",
       "Captures the screen or clipboard.", "Remove it." + _VERIFY),
    _r("THEFT-CLOUD-TOKEN", "credential-theft", 25,
       r"get-azaccesstoken|az\s+account\s+get-access-token|gcloud\s+auth\s+(?:print-access-token|application-default)|aws\s+sts\s+get-session-token|169\.254\.169\.254|metadata\.google\.internal|metadata/identity/oauth2|\bprintenv\b",
       "Reads cloud access tokens or the cloud metadata service.", "Remove it." + _VERIFY),

    # ------------------------------------------------------------- persistence
    _r("PERSIST-AUTORUN", "persistence", 30,
       r"currentversion\\run(?:once)?\b|\\start menu\\programs\\startup|winlogon[^\r\n]*(?:shell|userinit)|image\s+file\s+execution\s+options|appinit_dlls|appcertdlls|userinitmprlogonscript|inprocserver32|\\lsa\\[^\r\n]*(?:security|authentication|notification)\s+packages|\\print\\monitors|\\time\s+providers|\\sethc\b|\butilman\b",
       "Writes a startup, logon or hijack location so code runs again later.", "Remove it. A remediation policy should leave nothing behind." + _VERIFY),
    _r("PERSIST-SCHEDULED", "persistence", 15,
       r"register-scheduledtask|new-scheduledtask\b|schtasks[^\r\n]*/create|\bcrontab\b|/etc/cron|/var/spool/cron|launchctl\s+(?:load|bootstrap|submit)|/library/launch(?:daemons|agents)|systemctl\s+enable|/etc/systemd/system|/etc/init\.d|rc\.local\b",
       "Creates a scheduled task, service unit or launch item that outlives the job.", "If it must persist, build it as a reviewed capability. Otherwise clean it up before exiting." + _VERIFY),
    _r("PERSIST-SERVICE-CREATE", "persistence", 20, r"\bnew-service\b|\bsc(?:\.exe)?\s+create\b|\bnssm\s+install\b|\binstall-service\b",
       "Installs a service.", "Install services through Package.Ensure with a signed installer." + _VERIFY),
    _r("PERSIST-WMI", "persistence", 35, r"__eventfilter|commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding|register-wmievent",
       "Creates a WMI event subscription, a hidden persistence mechanism.", "Remove it." + _VERIFY),
    _r("PERSIST-SHELL-PROFILE", "persistence", 20,
       r"\$profile\b|microsoft\.powershell_profile|\.bashrc|\.bash_profile|\.zshrc|(?<![\w.])\.profile\b|/etc/profile|/etc/bash\.bashrc|/etc/environment|ld\.so\.preload|\bld_preload\b|dyld_insert_libraries",
       "Edits a shell profile or loader setting, so code runs whenever someone opens a shell.", "Remove it." + _VERIFY),
    _r("PERSIST-SSH-ACCESS", "persistence", 35, r"authorized_keys|\bsshd_config\b|administrators_authorized_keys",
       "Changes who can log in over SSH.", "Manage SSH access through your identity system." + _VERIFY),
    _r("PERSIST-BITS-JOB", "persistence", 25, r"start-bitstransfer[^\r\n]*-asynchronous|bitsadmin[^\r\n]*/(?:setnotifycmdline|create)",
       "Creates a background transfer job that can run a command later.", "Remove it." + _VERIFY),

    # ----------------------------------------------------- accounts / privilege
    _r("ACCT-CREATE", "accounts", 25,
       r"\bnew-localuser\b|\bnew-aduser\b|\bnet1?\s+user\s+\S+[^\r\n]*/add\b|\buseradd\b|\badduser\b|dscl[^\r\n]*-create|sysadminctl[^\r\n]*-adduser",
       "Creates an account.", "Create accounts through your identity system." + _VERIFY),
    _r("ACCT-PRIVILEGE-GRANT", "accounts", 35,
       r"add-localgroupmember[^\r\n]*administrators|add-adgroupmember|net1?\s+localgroup\s+\"?administrators\"?[^\r\n]*/add|usermod[^\r\n]*-a?G\s*\w*(?:sudo|wheel|admin)|dseditgroup[^\r\n]*admin[^\r\n]*-a|\bvisudo\b|/etc/sudoers|\bnopasswd\b|sudoers\.d|chmod\s+[ugoa]*\+s\b|\bchmod\s+[2467][0-7]{3}\b|\bsetcap\b|sedebugprivilege|sebackupprivilege|\bntrights\b",
       "Grants administrator or elevated rights.", "Manage privileged access through your identity system." + _VERIFY),
    _r("ACCT-DOMAIN-ADMIN", "accounts", 40,
       r"(?:add-adgroupmember|net1?\s+group|add-adprincipalgroupmembership)[^\r\n]*(?:domain admins|enterprise admins|schema admins)",
       "Adds a member to Domain, Enterprise or Schema Admins. That is control of the whole domain.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("ACCT-PASSWORD-OR-ENABLE", "accounts", 30,
       r"set-localuser[^\r\n]*-password|\bnet1?\s+user\s+\S+\s+(?!/)\S+|\bchpasswd\b|passwd\s+--stdin|dscl[^\r\n]*-passwd|sysadminctl[^\r\n]*-resetpasswordfor|set-adaccountpassword|reset-computermachinepassword|unlock-adaccount|enable-localuser|net\s+user\s+administrator[^\r\n]*/active:yes|enable-aduser",
       "Sets a password or enables an account, which creates standing access.", "Use your identity system or LAPS." + _VERIFY),
    _r("PRIV-IMPERSONATION", "accounts", 25,
       r"\blogonuser\b|\bimpersonat\w*|createprocesswithlogon|createprocessasuser|\brunas\b[^\r\n]*/user|psexec[^\r\n]*\s-s\b|-credential\s+\(?get-credential|start-process[^\r\n]*-credential",
       "Runs something as another user or steals a user's token.", "Remove it." + _VERIFY),

    # -------------------------------------------------------------- destructive
    _r("DESTR-DISK-WIPE", "destructive", 40,
       r"\bformat-volume\b|\bclear-disk\b|\bremove-partition\b|\binitialize-disk\b|\bdiskpart\b|cipher(?:\.exe)?\s+/w|(?:^|[;&|]\s*)format\s+[a-z]:|dd\s+[^\r\n]*of=/dev/|\bmkfs(?:\.\w+)?\s|\bwipefs\b|(?:^|[;&|]\s*)shred\s|\bblkdiscard\b|diskutil\s+(?:erase|partitiondisk|securee?rase|zerodisk)|\bsdelete\b|\bfdisk\b|>\s*/dev/(?:sd|nvme|disk)|reset-physicaldisk",
       "Wipes, formats or repartitions a disk.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("DESTR-BACKUP-DELETE", "destructive", 40,
       r"vssadmin[^\r\n]*(?:delete\s+shadows|resize\s+shadowstorage)|wmic[^\r\n]*shadowcopy[^\r\n]*delete|win32_shadowcopy[^\r\n]*delete|bcdedit[^\r\n]*(?:/delete|recoveryenabled\s+no)|wbadmin[^\r\n]*delete|\btmutil\s+(?:delete|disable)|remove-computerrestorepoint|disable-computerrestore",
       "Deletes backups, shadow copies or recovery settings. This is how ransomware prevents recovery.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("DESTR-ROOT-DELETE", "destructive", 40,
       r"\brm\s+-\w*[rf]\w*\s+(?:--no-preserve-root\s+)?[\"']?(?:/|/\*|~/?\*?|\$home/?\*?|/(?:home|etc|usr|var|bin|sbin|boot|lib|opt|system|library|users|applications)/?\*?)[\"']?(?:\s|$)|"
       r"\bremove-item\b[^\r\n]*[\"']?(?:[a-z]:\\?\*?|[a-z]:\\(?:windows|users|program files(?: \(x86\))?|programdata)\\?\*?|\$env:(?:systemdrive|systemroot|windir|programfiles|programdata|userprofile)\\?\*?)[\"']?(?:\s|$)[^\r\n]*-recurse|"
       r"\b(?:rd|rmdir|del|erase)\s+(?:/[sq]\s+)+[a-z]:\\?(?:\s|$)|\bremove-item\b[^\r\n]*hk(?:lm|cu|cr):\\?[\"']?\s[^\r\n]*-recurse|\breg(?:\.exe)?\s+delete\s+hk(?:lm|cu)\\(?:software|system)\s+/f",
       "Deletes a drive root, a system or user-data folder, or a whole registry hive.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("DESTR-UNGUARDED-DELETE", "destructive", 25,
       r"\brm\s+-\w*[rf]\w*\s+[\"']?\$\{?[A-Za-z_]\w*\}?(?:/[^\s\"']*)?\*?[\"']?|\bremove-item\b[^\r\n]*[\"']?\$\w+\\?\*?[\"']?[^\r\n]*-(?:recurse|force)",
       "Deletes a path built from a variable. If the variable is ever empty the command runs against the parent or the drive root.",
       "Check the variable is set and the path exists and sits where you expect before deleting (in Bash use ${VAR:?})." + _VERIFY,
       check=lambda line, text: ":?" not in line),
    _r("DESTR-RECURSIVE-DELETE", "destructive", 10, r"\bremove-item\b[^\r\n]*-recurse[^\r\n]*-force|\brm\s+-\w*r\w*f|\brm\s+-\w*f\w*r",
       "Deletes a folder tree without asking.", "Delete only the exact files you created or intend to remove." + _VERIFY),
    _r("DESTR-RESTART", "destructive", 12,
       r"\b(?:restart-computer|stop-computer)\b|\bshutdown(?:\.exe)?\s|(?:^|[;&|]\s*)(?:reboot|halt|poweroff)\b|\binit\s+[06]\b|systemctl\s+(?:reboot|poweroff|halt)",
       "Restarts or shuts down the endpoint. People can lose unsaved work.", "Let the maintenance window and restart handling do this, or schedule it politely." + _VERIFY),
    _r("DESTR-RANSOM-INDICATOR", "destructive", 40,
       r"\bransom\w*|your files (?:have been|are) encrypted|how_to_(?:decrypt|recover)|decrypt_instructions|\bbitcoin\b|monero\s+wallet|\.(?:lockbit|ryuk|conti)\b",
       "Contains ransomware language.", "Remove it." + _NOT_PERMITTED, prohibited=True),
    _r("DESTR-MASS-SERVICE-OP", "destructive", 15, r"\bget-service\b[^\r\n]*\|\s*(?:stop-service|set-service)",
       "Stops or reconfigures every service matched by a filter.", "Name the exact services." + _VERIFY),
    _r("DESTR-UPDATES-OFF", "destructive", 15,
       r"stop-service\s+wuauserv|set-service[^\r\n]*wuauserv[^\r\n]*disabled|\bnoautoupdate\b|disablewindowsupdateaccess|softwareupdate\s+--schedule\s+off|apt-mark\s+hold|unattended-upgrades[^\r\n]*(?:remove|disable)",
       "Turns off operating-system updates.", "Manage updates through your patching tool." + _VERIFY),

    # -------------------------------------------------------------- permissions
    _r("PERM-WORLD-WRITABLE", "permissions", 25,
       r"\bchmod\s+(?:-\w+\s+)?(?:0?777|666|[ao]\+[rwx]*w)\b|\bchmod\s+-R\s+7\d\d\b|icacls[^\r\n]*(?:everyone|authenticated users|builtin\\users|\busers\b)[^\r\n]*:[^\r\n]*\(?(?:f|m|w|gw|ga)\)|filesystemaccessrule[^\r\n]*(?:everyone|users)",
       "Lets every user change a file or folder. Anyone could then swap a program that runs with high privilege.",
       "Grant the narrowest rights to a named account or group." + _VERIFY),
    _r("PERM-OWNERSHIP-TAKE", "permissions", 15, r"\btakeown\b|\bchown\s+-R\b|icacls[^\r\n]*/setowner|icacls[^\r\n]*/reset\s+/t",
       "Takes ownership of files or resets permissions across a tree.", "Change only specific paths you intend to." + _VERIFY),

    # -------------------------------------------------------------- lateral
    _r("LATERAL-MOVEMENT", "lateral-movement", 30,
       r"invoke-command[^\r\n]*-(?:computername|session|hostname)|\benter-pssession\b|\bnew-pssession\b|\bnew-cimsession\b|\bwinrs\b|\bpsexec(?:64)?\b|invoke-wmimethod[^\r\n]*-computername|wmic[^\r\n]*/node|(?:^|[;&|]\s*)ssh\s+(?!-V)\S+@|(?:^|[;&|]\s*)(?:scp|sftp)\s|\brsync\s[^\r\n]*@|\bansible\b|\bsshpass\b|\bnet\s+use\s+\\\\|\bmstsc\b|\bxfreerdp\b|\btelnet\b|\bcmdkey\s+/add",
       "Reaches out to other computers from the endpoint. A remediation script should change only the machine it runs on.",
       "Remove it. Use a separate policy for each endpoint's own change." + _VERIFY),

    # --------------------------------------------------------- supply chain
    _r("SUPPLY-UNPINNED-INSTALL", "supply-chain", 12,
       r"\binstall-module\b|\bpip3?\s+install\b|\bnpm\s+install\b|\bgem\s+install\b|\bchoco\s+install\b|\bbrew\s+install\b|\bapt(?:-get)?\s+install\b|\byum\s+install\b|\bdnf\s+install\b|\bwinget\s+install\b|\binstall-package\b|\bnuget\s+install\b",
       "Installs software from inside a script, from a source and version nobody reviewed.",
       "Use Package.Ensure with an exact version so the install is verified." + _VERIFY, check=_unpinned),
    _r("SUPPLY-TRUSTED-REPO", "supply-chain", 25, r"set-psrepository[^\r\n]*trusted|\btrustedhosts\b|--trusted-host|install-packageprovider|add-apt-repository|\bapt-key\b|trusted=yes",
       "Marks a package source as trusted or adds a new one.", "Do not change package-trust settings from a script." + _VERIFY),

    # ------------------------------------------------------------- reliability
    _r("RUN-INTERACTIVE", "runtime", 12,
       r"\bread-host\b|(?:^|[;&|]\s*)pause\b|\bget-credential\b|\bout-gridview\b|\bshow-command\b|\[system\.windows\.forms\.messagebox\]|(?:^|[;&|]\s*)msg\s+\*|(?:^|[;&|]\s*)read\s+-[sp]\b|wscript\.shell[^\r\n]*popup",
       "Waits for a person to respond. The broker runs the script with nobody at the screen, so it hangs until the time limit and then fails.",
       "Take inputs from the policy or the endpoint, never from a prompt." + _VERIFY),
    _r("RUN-USER-CONTEXT", "runtime", 15,
       r"\bhkcu:|hkey_current_user|\$env:(?:appdata|localappdata|userprofile|homepath|homedrive|username)\b|getfolderpath\(\s*['\"]?(?:desktop|mydocuments|applicationdata|localapplicationdata|startmenu|startup)|(?:^|\s)~/|\$home\b|\$\{?home\}?|%userprofile%|%appdata%",
       "Uses the current user's profile or registry. The broker runs as SYSTEM (or root), so this is the service account's profile, not the logged-in person's.",
       "Use machine-wide locations (HKLM, ProgramData) or loop over the real user profiles explicitly." + _VERIFY),
    _r("RUN-MAPPED-DRIVE", "runtime", 6, r"\bnew-psdrive[^\r\n]*-persist|\bnet\s+use\s+[a-z]:|(?<![\w:])[h-z]:\\",
       "Relies on a mapped drive letter. Mapped drives belong to a user session and do not exist for the broker.", "Use the full UNC or local path." + _VERIFY),
    _r("RUN-INFINITE-LOOP", "runtime", 12,
       r"\bwhile\s*\(\s*(?:\$true|1)\s*\)|\bfor\s*\(\s*;\s*;\s*\)|(?:^|[;&|]\s*)while\s+(?::|true)\b|\buntil\s+false\b",
       "A loop with no visible way out. If its condition never changes the script hangs until the time limit.",
       "Add a maximum attempt count or a deadline." + _VERIFY, check=_loop_unguarded),
    _r("RUN-LONG-SLEEP", "runtime", 5, r"\bstart-sleep\s+(?:-s(?:econds)?\s+)?(?:[3-9]\d{2}|\d{4,})\b|(?:^|[;&|]\s*)sleep\s+(?:[3-9]\d{2}|\d{4,})\b",
       "Sleeps for five minutes or more, which may exceed the broker's time limit.", "Poll with a short sleep and a deadline instead." + _VERIFY),
    _r("RUN-TEMP-EXEC", "runtime", 20,
       r"(?:start-process|invoke-item|chmod\s+\+x|(?:^|[;&|]\s*)&\s|(?:^|[;&|]\s*)\.\s|\b(?:ba)?sh\s)[^\r\n]*(?:\$env:(?:temp|tmp)|c:\\windows\\temp|%temp%|/tmp/|/var/tmp/|\\users\\public\\|/dev/shm)",
       "Runs code from a folder any user can write to. Another process could replace it first.",
       "Put executables in a folder only administrators can write, and verify a hash before running." + _VERIFY),
]


def _build_index():
    ids = [r.id for r in RULES]
    dupes = {i for i in ids if ids.count(i) > 1}
    assert not dupes, f"duplicate rule ids: {sorted(dupes)}"
    return {r.id: r for r in RULES}


BY_ID = _build_index()
