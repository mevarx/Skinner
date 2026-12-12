package redteam

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func incidentByEntity(t *testing.T, rep Report, entity string) Incident {
	t.Helper()
	for _, in := range rep.Incidents {
		if in.Entity == entity {
			return in
		}
	}
	t.Fatalf("no incident for entity %q in %+v", entity, rep.Incidents)
	return Incident{}
}

func TestAuditDetectCorrelatesEntityTimelines(t *testing.T) {
	evidence := strings.Join([]string{
		"Computer=FS01 EventID=4769 ServiceName=HTTP/fs01 TicketEncryptionType=0x17",
		`Computer=FS01 psexec \\DC01 cmd.exe`,
		"Computer=FS01 chisel client 10.0.0.9:8080",
		"Computer=WS02 vssadmin create shadow /for=C:",
		"Computer=WS02 SeImpersonatePrivilege assigned to svc-web",
	}, "\n")
	rep := AuditDetect(strings.NewReader(evidence))
	if len(rep.Incidents) != 2 {
		t.Fatalf("incidents = %d, want 2: %+v", len(rep.Incidents), rep.Incidents)
	}

	fs01 := incidentByEntity(t, rep, "fs01")
	wantPhases := []string{"credential-access", "lateral-movement", "command-and-control"}
	if !reflect.DeepEqual(fs01.Phases, wantPhases) {
		t.Fatalf("phases = %v, want %v", fs01.Phases, wantPhases)
	}
	wantRules := []string{"detect-kerberoast", "detect-lateral-tools", "detect-tunnel"}
	if !reflect.DeepEqual(fs01.Rules, wantRules) {
		t.Fatalf("rules = %v, want %v", fs01.Rules, wantRules)
	}
	if fs01.Line != 1 || fs01.EndLine != 3 || fs01.Severity != "high" {
		t.Fatalf("unexpected span/severity: %+v", fs01)
	}
	if !strings.Contains(fs01.Summary, "credential-access → lateral-movement → command-and-control") {
		t.Fatalf("summary is not an ordered narrative: %q", fs01.Summary)
	}
	if !strings.Contains(fs01.Containment, "egress") {
		t.Fatalf("containment should follow the furthest phase: %q", fs01.Containment)
	}
	if len(fs01.Techniques) == 0 {
		t.Fatalf("incident lost its techniques: %+v", fs01)
	}

	ws02 := incidentByEntity(t, rep, "ws02")
	if !reflect.DeepEqual(ws02.Phases, []string{"privilege-escalation", "credential-access"}) {
		t.Fatalf("ws02 phases = %v", ws02.Phases)
	}
	if !strings.Contains(ws02.Containment, "Rotate") {
		t.Fatalf("ws02 containment should follow the furthest phase: %q", ws02.Containment)
	}
}

func TestAuditDetectKeepsSinglePhaseFlat(t *testing.T) {
	rep := AuditDetect(strings.NewReader(strings.Join([]string{
		"Computer=FS01 procdump64.exe -ma lsass.exe",
		`Computer=FS01 reg save HKLM\SAM C:\temp\sam.hiv`,
	}, "\n")))
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(rep.Findings))
	}
	if len(rep.Incidents) != 0 {
		t.Fatalf("one phase must not become an incident: %+v", rep.Incidents)
	}
}

func TestAuditDetectFlagsSpraySuccess(t *testing.T) {
	lines := make([]string, 0, 14)
	for i := 0; i < 12; i++ {
		lines = append(lines, "EventID=4625 Computer=DC01 user=alice logon failure")
	}
	lines = append(lines, "EventID=4624 Computer=DC01 user=alice logon success")
	rep := AuditDetect(strings.NewReader(strings.Join(lines, "\n")))

	var success *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Rule == "detect-spray-success" {
			success = &rep.Findings[i]
		}
	}
	if success == nil {
		t.Fatalf("missing spray-success finding: %+v", rep.Findings)
	}
	if success.Count != 12 || success.Severity != "critical" || success.Technique != "T1078" || success.EndLine <= success.Line {
		t.Fatalf("unexpected spray-success finding: %+v", success)
	}
	if rep.Verdict != "actionable" {
		t.Fatalf("verdict = %q", rep.Verdict)
	}
}

func TestAuditDetectSpraySuccessEntersTimeline(t *testing.T) {
	lines := make([]string, 0, 16)
	for i := 0; i < 12; i++ {
		lines = append(lines, "EventID=4625 Computer=DC01 logon failure")
	}
	lines = append(lines, "EventID=4624 Computer=DC01 logon success")
	lines = append(lines, `Computer=DC01 psexec \\WS03 cmd.exe`)
	rep := AuditDetect(strings.NewReader(strings.Join(lines, "\n")))

	dc01 := incidentByEntity(t, rep, "dc01")
	if !reflect.DeepEqual(dc01.Phases, []string{"credential-access", "lateral-movement"}) {
		t.Fatalf("phases = %v", dc01.Phases)
	}
	found := false
	for _, rule := range dc01.Rules {
		if rule == "detect-spray-success" {
			found = true
		}
	}
	if !found {
		t.Fatalf("spray-success missing from timeline: %v", dc01.Rules)
	}
}

func TestAuditDetectIncidentsDoNotEchoCapturedValues(t *testing.T) {
	rep := AuditDetect(strings.NewReader(strings.Join([]string{
		"Computer=FS01 chisel client 10.0.0.9:8080 password=SuperSecret123",
		"Computer=FS01 procdump64.exe -ma lsass.exe key=AKIAABCDEFGHIJKLMNOP",
	}, "\n")))
	if len(rep.Incidents) != 1 || rep.Incidents[0].Entity != "fs01" {
		t.Fatalf("unexpected incidents: %+v", rep.Incidents)
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SuperSecret123", "AKIAABCDEFGHIJKLMNOP"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("report echoed captured value %q", secret)
		}
	}
}

func TestAuditDetectCorrelationIsDeterministic(t *testing.T) {
	evidence := strings.Join([]string{
		"Computer=B chisel client 10.0.0.9:8080",
		"Computer=B procdump64.exe -ma lsass.exe",
		"Computer=A vssadmin create shadow /for=C:",
		"Computer=A psexec \\\\host cmd.exe",
	}, "\n")
	first := AuditDetect(strings.NewReader(evidence))
	for i := 0; i < 5; i++ {
		if next := AuditDetect(strings.NewReader(evidence)); !reflect.DeepEqual(first, next) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, first.Incidents, next.Incidents)
		}
	}
	if len(first.Incidents) != 2 || first.Incidents[0].Entity != "b" {
		t.Fatalf("incidents not in timeline order: %+v", first.Incidents)
	}
}

func TestAuditDetectIncidentsAreBounded(t *testing.T) {
	lines := make([]string, 0, maxIncidents*4+8)
	for i := 0; i < maxIncidents+20; i++ {
		host := fmt.Sprintf("host%03d", i)
		lines = append(lines, "Computer="+host+" procdump64.exe -ma lsass.exe")
		lines = append(lines, "Computer="+host+" chisel client 10.0.0.9:8080")
	}
	rep := AuditDetect(strings.NewReader(strings.Join(lines, "\n")))
	if len(rep.Incidents) != maxIncidents {
		t.Fatalf("incidents = %d, want %d", len(rep.Incidents), maxIncidents)
	}
	if len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "truncated") {
		t.Fatalf("missing truncation note: %+v", rep.Notes)
	}
}

func TestAuditDetectUnattributedLinesDoNotMergeIntoSyntheticIncident(t *testing.T) {
	rep := AuditDetect(strings.NewReader(strings.Join([]string{
		"procdump64.exe -ma lsass.exe",
		"chisel client 10.0.0.9:8080",
	}, "\n")))
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(rep.Findings))
	}
	if len(rep.Incidents) != 0 {
		t.Fatalf("unattributed hits must not merge into synthetic incident: %+v", rep.Incidents)
	}
}
