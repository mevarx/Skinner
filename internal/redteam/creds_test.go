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

func TestAuditCredsExpandedFormats(t *testing.T) {
	awsSecret := strings.Repeat("Ab1+/", 10)
	gcpKey := "AIza" + strings.Repeat("A", 35)
	lines := []string{
		"Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"x-api-key: livekey_9f8e7d6c5b4a",
		"https://hooks.slack.com/services/" + "T12345678/" + "B12345678/" + "abcdefghijklmnopqrstuvwx",
		"glpat-AbCdEfGhIjKlMnOpQrStUvWx",
		"SG.AbCdEfGhIjKlMnOp.QrStUvWxYz0123456789Ab",
		gcpKey,
		"pypi-AbCdEfGhIjKlMnOpQrStUvWxYz",
		"npm_" + strings.Repeat("aB3", 12),
		"sk_live_AbCdEfGhIjKlMnOpQrStUv",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----",
		"Cookie: JSESSIONID=ABCDEF1234567890; theme=dark",
		"Set-Cookie: PHPSESSID=9876543210abcdef; Path=/",
		"GET /cb?refresh_token=abc123def456ghi789",
		"aws_secret_access_key = " + awsSecret,
		"Authorization: Bearer tokenvalue1234567890",
	}
	rep := AuditCreds(strings.NewReader(strings.Join(lines, "\n")))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable report, got %+v", rep)
	}
	got := make(map[string]Finding, len(rep.Findings))
	for _, f := range rep.Findings {
		got[f.Rule] = f
	}
	for _, rule := range []string{
		"creds-basic-auth-header", "creds-x-api-key", "creds-slack-webhook",
		"creds-gitlab-token", "creds-sendgrid-key", "creds-gcp-api-key",
		"creds-pypi-token", "creds-npm-token", "creds-stripe-key",
		"creds-private-key", "creds-session-cookie", "creds-credential-parameter",
		"creds-aws-secret-key", "creds-bearer-token",
	} {
		if _, ok := got[rule]; !ok {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"dXNlcjpwYXNzd29yZA==", "livekey_9f8e7d6c5b4a", "T12345678/B12345678",
		"AbCdEfGhIjKlMnOpQrStUvWx", "QrStUvWxYz0123456789Ab", gcpKey,
		"JSESSIONID=ABCDEF1234567890", "PHPSESSID=9876543210abcdef",
		"abc123def456ghi789", awsSecret, "tokenvalue1234567890",
	} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("report leaked secret material %q", secret)
		}
	}
}

func TestAuditCredsCountsMatchedLines(t *testing.T) {
	evidence := "Authorization: Bearer aaaaaaaaaaaa1111\nAuthorization: Bearer bbbbbbbbbbbb2222\n"
	rep := AuditCreds(strings.NewReader(evidence))
	if len(rep.Findings) != 1 {
		t.Fatalf("expected a single deduped bearer finding, got %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.Rule != "creds-bearer-token" || f.Line != 1 || f.Count != 2 {
		t.Fatalf("unexpected count/line for bearer finding: %+v", f)
	}
}
