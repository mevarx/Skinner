// Package offense is an inert, Go-native catalog of the public
// Offensive-Security-Tools collection. It records each tool's name and a
// one-line description only: it contains no executable capability, no command
// lines, and no network or credential logic. The redteam arsenal analyzer uses
// it as a name index when inventorying a local copy of the collection.
package offense

// Tool is one entry from the collection's public inventory.
type Tool struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

var tools = []Tool{
	{Name: "BadSuccessor.ps1", Summary: "PowerShell script for AD exploitation/enumeration"},
	{Name: "Certipy.exe", Summary: "Tool for enumerating and exploiting Active Directory Certificate Services (AD CS)"},
	{Name: "DFSCoerce", Summary: "Tool to coerce authentication via DFSRP"},
	{Name: "gMSADumper.py", Summary: "Extracts passwords from Group Managed Service Accounts (gMSA)"},
	{Name: "kerbrute", Summary: "Rapid Active Directory enumeration and brute force via Kerberos Pre-Authentication"},
	{Name: "krbrelayx", Summary: "Toolkit for Kerberos relay attacks (includes addspn, dnstool, and printerbug)"},
	{Name: "ntlm_theft", Summary: "Generates multiple types of NTLMv2 hash theft files (xlsx, docx, lnk, etc.)"},
	{Name: "PetitPotam", Summary: "Tool to coerce Windows hosts to authenticate to other machines via MS-EFSRPC"},
	{Name: "PKINITtools", Summary: "Utilities for PKINIT and certificate-based auth (gettgtpkinit, gets4uticket)"},
	{Name: "Powermad", Summary: "PowerShell tools for AD MachineAccountQuota exploitation and DNS updates"},
	{Name: "PowerView.ps1", Summary: "Situational awareness tool for Windows domains"},
	{Name: "pyLAPS", Summary: "Python tool to retrieve LAPS passwords from AD"},
	{Name: "pywhisker", Summary: "Python tool for Shadow Credentials exploitation"},
	{Name: "Rubeus.exe", Summary: "Toolset for raw Kerberos interaction and abuses"},
	{Name: "SharpDPAPI.exe", Summary: "C# port of Mimikatz DPAPI functionality for credential/backup key extraction"},
	{Name: "SharpHound", Summary: "BloodHound ingestors (C# and PowerShell versions)"},
	{Name: "SpoolSample.exe", Summary: "Tool to coerce Windows hosts to authenticate via the Print Spooler service"},
	{Name: "winrmexec", Summary: "WinRM shell execution and lateral movement tool"},
	{Name: "checkDisabledFunc.php", Summary: "PHP script to identify disabled functions in restricted web environments"},
	{Name: "InitialScanOSCP.py", Summary: "Automation script for initial target reconnaissance"},
	{Name: "pingHostDiscovery.py", Summary: "Python-based ICMP scanner for identifying live hosts on a network"},
	{Name: "portscan.sh", Summary: "Lightweight bash script for quick port discovery"},
	{Name: "smbEnumerationShares.py", Summary: "Script to automate the discovery and listing of SMB shares"},
	{Name: "uncommonWinPorts.ps1", Summary: "PowerShell script to identify non-standard open ports on Windows targets"},
	{Name: "dirsearch", Summary: "Advanced web path brute-forcing tool with custom wordlists and threading"},
	{Name: "gobuster", Summary: "Tool used to discover URIs, DNS subdomains, and virtual host names"},
	{Name: "linpeas.sh", Summary: "Privilege escalation path finder for Linux/Unix systems"},
	{Name: "nmap", Summary: "Industry-standard network scanner (Linux & Windows binaries included)"},
	{Name: "pspy64", Summary: "Monitor Linux processes in real-time without root permissions"},
	{Name: "SetAcl", Summary: "Advanced tool for managing Windows permissions (x64 and x86 versions)"},
	{Name: "Sysinternals", Summary: "Full suite of Microsoft troubleshooting and security utilities (AccessChk, PsExec, etc.)"},
	{Name: "winPEAS", Summary: "Windows Privilege Escalation Awesome Scripts (Batch and .exe versions)"},
	{Name: "GPOwned", Summary: "Python tool to identify and exploit insecure GPOs by searching for sensitive information"},
	{Name: "Group3r.exe", Summary: "Tool for finding vulnerabilities in AD Group Policy from a user's perspective"},
	{Name: "RunasCs.exe", Summary: "A better `runas` for Windows, allowing command execution with different credentials including networking"},
	{Name: "SharpGPO.exe", Summary: "Utility to enumerate and interact with Group Policies"},
	{Name: "Whisker.exe", Summary: "C# tool for Shadow Credentials exploitation to take over accounts"},
	{Name: "directoryLists", Summary: "Targeted wordlists for API endpoints, SNMP, and web directory fuzzing (IIS, Raft, etc.)"},
	{Name: "gdb_commands", Summary: "Python scripts and `.gdbinit` for binary analysis (pattern generation, checksec)"},
	{Name: "git-dumper", Summary: "A tool to dump a git repository from a website when the `.git` folder is exposed"},
	{Name: "passwordList", Summary: "High-probability password lists (e.g., Top 1 Million list)"},
	{Name: "badodf", Summary: "Python tool to create malicious ODT files that trigger NTLM credential theft or execute commands"},
	{Name: "macro_reverse_shell", Summary: "Automation script to generate weaponized Office macros for reverse shell connectivity"},
	{Name: "chisel", Summary: "Fast TCP/UDP tunnel over HTTP, secured via SSH. Includes Linux and Windows (x64/x86) binaries"},
	{Name: "ligolo-ng", Summary: "Advanced tunneling tool that uses a TUN interface to simulate a real network connection (Agent & Proxy)"},
	{Name: "plink.exe", Summary: "PuTTY command-line connection utility, used for SSH remote port forwarding on Windows"},
	{Name: "socat", Summary: "Multipurpose relay tool (the \"Netcat on steroids\") for port forwarding and complex networking"},
	{Name: "DecryptAutoLogon.exe", Summary: "Recovers cleartext credentials from Windows AutoLogon registry keys"},
	{Name: "mimikatz", Summary: "The industry-standard tool for credential dumping (includes trunk versions for x86/x64 and PowerShell)"},
	{Name: "pamLogger / pamspy", Summary: "Linux-based tools to intercept and log credentials via the PAM (Pluggable Authentication Modules)"},
	{Name: "PowerUp / PrivescCheck", Summary: "PowerShell scripts for finding common Windows misconfigurations and PrivEsc vectors"},
	{Name: "RemotePotato0", Summary: "Tool to achieve local privilege escalation from a domain user to SYSTEM via NTLM relay"},
	{Name: "RunasCs", Summary: "Advanced `runas` replacement (includes .NET 2.0 version for legacy compatibility)"},
	{Name: "Seatbelt.exe", Summary: "C# project for performing local system \"safety checks\" for privilege escalation"},
	{Name: "unix-privesc-check", Summary: "Shell script to find common privilege escalation vectors on Unix/Linux systems"},
	{Name: "demontime", Summary: "Obfuscated PowerShell reverse shell templates designed to bypass basic AV signatures"},
	{Name: "forward-shell", Summary: "Python-based \"Forward Shell\" for environments where reverse/bind shells are impossible (uses command execution via web requests)"},
	{Name: "JWT_Forward_Shell", Summary: "Specialized forward shell that utilizes JSON Web Tokens for command transport"},
	{Name: "nc / Netcat", Summary: "The \"TCP/IP Swiss Army Knife\" (includes Linux and Windows x86/x64 binaries)"},
	{Name: "pentestmonkey", Summary: "The classic, reliable PHP reverse shell and various one-liners"},
	{Name: "powercat.ps1", Summary: "A PowerShell-native implementation of Netcat"},
	{Name: "Web Shells", Summary: "Multi-platform web shells including `.aspx` (IIS), `.jsp` (Tomcat/Java), and `.js` (Node.js)"},
	{Name: "mssql_shell.py", Summary: "Specialized script for obtaining a shell via MSSQL `xp_cmdshell` exploitation"},
	{Name: "FullPowers.exe", Summary: "Recovers \"hidden\" default privileges in a service trace (e.g., getting SeImpersonate back)"},
	{Name: "GodPotato-NET4.exe", Summary: "Modern impersonation exploit targeting .NET 4 environments; effective on newer Windows builds"},
	{Name: "JuicyPotato / NG", Summary: "The classic BITS service exploit (NG version is optimized for newer OS versions)"},
	{Name: "PrintSpoofer64.exe", Summary: "Abuse of the Print Spooler service for SYSTEM escalation (extremely reliable on Server 2016/2019)"},
	{Name: "SharpEfsPotato.exe", Summary: "C# implementation of the EFS-based impersonation exploit"},
	{Name: "SweetPotato.exe", Summary: "A collection of various Potato-style exploits (Juicy, PrintSpoofer, etc.) in a single binary"},
	{Name: "CrackMapExec (CME)", Summary: "The ultimate post-exploitation tool for AD; automates credential spraying, dumping, and lateral movement"},
	{Name: "evil-winrm", Summary: "The best shell for WinRM exploitation; supports file uploads, command history, and script loading"},
	{Name: "impacket", Summary: "Full suite of Python classes for working with network protocols (SMB, MSSQL, Kerberos, etc.)"},
	{Name: "joomscan", Summary: "Specialized vulnerability scanner for identifying flaws in Joomla CMS installations"},
	{Name: "KeeThief / KeeTheft", Summary: "Tools for extracting KeePass master keys from the memory of a running process"},
	{Name: "maskprocessor", Summary: "High-performance word generator based on character masks for advanced password cracking"},
	{Name: "kwprocessor", Summary: "Advanced keyboard-walk generator (e.g., \"qwerty\") for creating custom dictionaries"},
}

// Tools returns a copy of the catalog so callers cannot mutate it.
func Tools() []Tool {
	out := make([]Tool, len(tools))
	copy(out, tools)
	return out
}
