package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReconExtractsIPv6MetadataAndHeaders(t *testing.T) {
	evidence := strings.Join([]string{
		`service reachable at [fd00::10]:8443/api`,
		`fetch http://169.254.170.2/v2/credentials/ from container`,
		`Authorization: Basic dXNlcjpwYXNzd29yZA==`,
		`GET /console and /graphql on the management host`,
		`Via: 1.1 lab-proxy`,
	}, "\n")
	rep := Recon(strings.NewReader(evidence))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable recon, got %+v", rep)
	}
	if rep.IOCs == nil || len(rep.IOCs.IPv6) != 1 || rep.IOCs.IPv6[0] != "fd00::10" {
		t.Fatalf("expected normalized IPv6 IOC, got %+v", rep.IOCs)
	}
	if !strings.Contains(strings.Join(rep.IOCs.Ports, ","), "8443") {
		t.Fatalf("expected bracketed IPv6 port, got %+v", rep.IOCs.Ports)
	}
	for _, rule := range []string{
		"recon-internal-address", "recon-cloud-metadata", "recon-secret-material",
		"recon-admin-surface", "recon-dev-endpoint", "recon-tech-disclosure",
	} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"dXNlcjpwYXNzd29yZA=="} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("recon report leaked %q: %s", leak, encoded)
		}
	}
}
