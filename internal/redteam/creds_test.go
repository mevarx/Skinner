package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

const credsEvidence = `2026-12-11T10:00:00Z GET https://svc.internal/admin?api_key=K9f3Q2xLm8Vb1Nc4 200
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
Set-Cookie: session_id=4b9f2a7c8d1e6f30; Path=/; Secure
aws_access_key_id = AKIAQWERTYUIOPASDFGH
-----BEGIN OPENSSH PRIVATE KEY-----`

func TestAuditCredsClasses(t *testing.T) {
	rep := AuditCreds(strings.NewReader(credsEvidence))
	if rep.Check != "creds" || rep.Verdict != "actionable" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	want := []string{
		"creds-credential-parameter", "creds-bearer-token", "creds-jwt",
		"creds-session-cookie", "creds-aws-access-key", "creds-private-key",
	}
	got := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		got[f.Rule] = true
		if f.Phase != "credential-access" || f.Line == 0 || f.Technique == "" || f.Remediation == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	for _, rule := range want {
		if !got[rule] {
			t.Fatalf("missing finding %q in %+v", rule, rep.Findings)
		}
	}
}

func TestAuditCredsNeverEchoesSecrets(t *testing.T) {
	rep := AuditCreds(strings.NewReader(credsEvidence))
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	report := string(encoded)
	for _, secret := range []string{"K9f3Q2xLm8Vb1Nc4", "AKIAQWERTYUIOPASDFGH", "4b9f2a7c8d1e6f30", "dozjgNry"} {
		if strings.Contains(report, secret) {
			t.Fatalf("report leaked secret material %q: %s", secret, report)
		}
	}
}

func TestAuditCredsClearAndIncomplete(t *testing.T) {
	clear := AuditCreds(strings.NewReader("GET /health 200\nuser=alice\n"))
	if clear.Verdict != "clear" || len(clear.Findings) != 0 {
		t.Fatalf("expected a clear verdict, got %+v", clear)
	}
	incomplete := AuditCreds(strings.NewReader("   \n"))
	if incomplete.Verdict != "incomplete" || len(incomplete.Gaps) == 0 {
		t.Fatalf("expected an incomplete verdict, got %+v", incomplete)
	}
}

func TestAuditCredsSkipsPlaceholders(t *testing.T) {
	rep := AuditCreds(strings.NewReader("password = your_password_here\n"))
	if len(rep.Findings) != 0 {
		t.Fatalf("placeholder must not flag: %+v", rep.Findings)
	}
}
