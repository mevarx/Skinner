package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

func detectEvidence() string {
	lines := []string{
		"process=procdump64.exe cmdline=procdump64.exe -ma lsass.exe",
		"vssadmin create shadow /for=C:",
		`reg save HKLM\SAM C:\temp\sam.hiv`,
		"sharpdpapi backupkey /target:DC01",
		"EventID=4769 ServiceName=HTTP/fs01 TicketEncryptionType=0x17",
		"EventID=4768 user=bob PreAuth=0x0",
		"certipy find -u user@corp.example",
		"petitpotam 10.0.0.9",
		"incognito.exe list_tokens",
		"SeImpersonatePrivilege assigned to svc-web",
		`psexec \\host cmd.exe`,
		`EventID=7045 ServiceName=PSEXESVC ImagePath=C:\Windows\PSEXESVC.exe`,
		"chisel client https://10.0.0.9:8080",
		"cobaltstrike beacon checkin jitter=20",
		"powershell -nop -w hidden -c IEX (New-Object Net.Sockets.TcpClient)",
		"GET /uploads/shell.php HTTP/1.1 200",
		"evilginx phishlet",
		`Document_Open macro createobject("WScript.Shell")`,
		"sharphound.exe -c All",
		"hydra -l admin -P rockyou.txt ssh://10.0.0.9",
		"User-Agent: sqlmap/1.7",
		"kerberoast",
		"asreproast",
	}
	for i := 0; i < 12; i++ {
		lines = append(lines, "EventID=4625 user=alice src=10.0.0.5 logon failure")
	}
	for i := 0; i < 24; i++ {
		lines = append(lines, "GET /admin HTTP/1.1 404")
	}
	return strings.Join(lines, "\n")
}

func TestAuditDetectFindsEachClass(t *testing.T) {
	rep := AuditDetect(strings.NewReader(detectEvidence()))
	if rep.Check != "detect" || rep.Verdict != "actionable" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	want := []string{
		"detect-lsass-access", "detect-sam-ntds", "detect-dpapi",
		"detect-kerberoast", "detect-asrep-roast", "detect-adcs-abuse",
		"detect-coercion", "detect-token-theft", "detect-impersonation-privilege",
		"detect-lateral-tools", "detect-remote-service", "detect-tunnel",
		"detect-c2-beacon", "detect-reverse-shell", "detect-webshell",
		"detect-phishing-kit", "detect-macro-doc", "detect-ad-discovery",
		"detect-password-attack", "detect-scanner-ua",
		"detect-auth-spray", "detect-web-bruteforce",
	}
	got := make(map[string]Finding, len(rep.Findings))
	for _, f := range rep.Findings {
		got[f.Rule] = f
		if f.Severity == "" || f.Phase == "" || f.Technique == "" || f.Indicator == "" || f.Remediation == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	for _, rule := range want {
		if _, ok := got[rule]; !ok {
			t.Fatalf("missing %q in %+v", rule, rep.Findings)
		}
	}
	if len(rep.Findings) != len(want) {
		t.Fatalf("findings = %d, want %d: %+v", len(rep.Findings), len(want), rep.Findings)
	}
}

func TestAuditDetectCountsBursts(t *testing.T) {
	rep := AuditDetect(strings.NewReader(detectEvidence()))
	byRule := make(map[string]Finding, len(rep.Findings))
	for _, f := range rep.Findings {
		byRule[f.Rule] = f
	}
	spray, ok := byRule["detect-auth-spray"]
	if !ok || spray.Count != 12 || spray.EndLine <= spray.Line {
		t.Fatalf("unexpected spray finding: %+v", spray)
	}
	web, ok := byRule["detect-web-bruteforce"]
	if !ok || web.Count != 24 || web.EndLine <= web.Line {
		t.Fatalf("unexpected web burst finding: %+v", web)
	}
}

func TestAuditDetectDoesNotEchoEvidence(t *testing.T) {
	evidence := detectEvidence() + "\nconfig password=SuperSecret123 key=AKIAABCDEFGHIJKLMNOP"
	rep := AuditDetect(strings.NewReader(evidence))
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SuperSecret123", "AKIAABCDEFGHIJKLMNOP"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("report echoed captured value %q", secret)
		}
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Remediation, "SuperSecret") || strings.Contains(f.Indicator, "SuperSecret") {
			t.Fatalf("finding echoed a captured value: %+v", f)
		}
	}
}

func TestAuditDetectClearAndBounded(t *testing.T) {
	clear := AuditDetect(strings.NewReader("GET /index.html HTTP/1.1 200\nservice started normally\n"))
	if clear.Verdict != "clear" || len(clear.Findings) != 0 {
		t.Fatalf("expected a clear verdict, got %+v", clear)
	}
	if clear.Reviewed != 2 {
		t.Fatalf("reviewed = %d, want 2", clear.Reviewed)
	}

	for name, in := range map[string]string{
		"empty":    "",
		"oversize": strings.Repeat("a", MaxEvidenceBytes+1),
	} {
		rep := AuditDetect(strings.NewReader(in))
		if rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
			t.Fatalf("%s: expected an incomplete verdict, got %+v", name, rep)
		}
	}
}
