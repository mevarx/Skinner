package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func runSecurityFixture(t *testing.T, check, evidence string) (string, error) {
	t.Helper()
	cmd := newRootCommand()
	var out strings.Builder
	cmd.SetArgs([]string{"security", check})
	cmd.SetIn(strings.NewReader(evidence))
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	return out.String(), err
}

func TestSecurityHeadersReport(t *testing.T) {
	out, err := runSecurityFixture(t, "headers", "HTTP/2 200\r\nX-Content-Type-Options: nosniff\r\nStrict-Transport-Security: max-age=0\r\nX-Ignored: DO_NOT_ECHO\r\n\r\n")
	if err != nil {
		t.Fatalf("headers check: %v", err)
	}
	var report struct {
		Verdict  string                  `json:"verdict"`
		Findings []struct{ Rule string } `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "blocked" || len(report.Findings) != 2 || report.Findings[0].Rule != "hsts-max-age" || report.Findings[1].Rule != "referrer-policy" || strings.Contains(out, "DO_NOT_ECHO") {
		t.Fatal("expected only HSTS and referrer policy findings, without evidence values")
	}
}

func TestSecurityHeadersClean(t *testing.T) {
	out, err := runSecurityFixture(t, "headers", "HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin\n")
	if err != nil || !strings.Contains(out, `"verdict": "pass"`) {
		t.Fatalf("expected passing header report: %v, %s", err, out)
	}
}

func TestSecurityCookiesRedactsIdentifiers(t *testing.T) {
	out, err := runSecurityFixture(t, "cookies", "HTTP/1.1 200 OK\nSet-Cookie: NEVER_PRINT_NAME=NEVER_PRINT_VALUE; SameSite=None\nSet-Cookie: __Host-good=synthetic; Secure; HttpOnly; SameSite=Lax; Path=/\n")
	if err != nil || strings.Contains(out, "NEVER_PRINT") || strings.Contains(out, "__Host-good") || !strings.Contains(out, "cookie-secure") || !strings.Contains(out, "cookie-httponly") || !strings.Contains(out, `"verdict": "blocked"`) {
		t.Fatal("expected redacted cookie findings")
	}
}

func TestSecurityCookiesIncompleteRetainsFindings(t *testing.T) {
	out, err := runSecurityFixture(t, "cookies", "HTTP/1.1 200 OK\nSet-Cookie: missing-flags=synthetic\nSet-Cookie: INVALID_SYNTHETIC\n")
	if err == nil || !strings.Contains(out, `"verdict": "incomplete"`) || !strings.Contains(out, "cookie-secure") || strings.Contains(out, "INVALID_SYNTHETIC") {
		t.Fatal("expected incomplete coverage with existing findings and no raw values")
	}
}

func TestSecurityRejectsOversizeAndBody(t *testing.T) {
	for _, input := range []string{
		strings.Repeat("DO_NOT_ECHO", 8192),
		"HTTP/1.1 200 OK\n\nDO_NOT_ECHO",
		"https://DO_NOT_ECHO.example/",
	} {
		out, err := runSecurityFixture(t, "headers", input)
		if err == nil || !strings.Contains(out, `"verdict": "incomplete"`) || bytes.Contains([]byte(out), []byte("DO_NOT_ECHO")) {
			t.Fatal("invalid evidence must return a redacted incomplete report")
		}
	}
}
