package redteam

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mevarx/Skinner/internal/tools"
)

func TestReconExtractsSurfaceAndFlagsExposures(t *testing.T) {
	evidence := strings.Join([]string{
		`GET https://user:synthetic-pass@db.internal:5432/status 200 Server: nginx`,
		`fetch https://api.example.com:8443/v2/items from 10.20.30.40`,
		`GET https://portal.example.test/admin/users 200 X-Powered-By: Express`,
		`token AKIAABCDEFGHIJKLMNOP leaked in note`,
		`curl http://169.254.169.254/latest/meta-data/iam/security-credentials/`,
		`artifact sha256=` + strings.Repeat("b", 64),
		`contact ops@example.com for access`,
	}, "\n")

	rep := Recon(strings.NewReader(evidence))
	if rep.Verdict != "actionable" || rep.Reviewed != 7 {
		t.Fatalf("unexpected recon verdict/reviewed: %+v", rep)
	}
	if rep.IOCs == nil || len(rep.IOCs.IPv4) != 2 || len(rep.IOCs.Domains) == 0 || len(rep.IOCs.URLs) != 4 || len(rep.IOCs.Emails) != 1 || len(rep.IOCs.SHA256) != 1 {
		t.Fatalf("unexpected recon IOCs: %+v", rep.IOCs)
	}
	if !strings.Contains(strings.Join(rep.IOCs.Ports, ","), "8443") {
		t.Fatalf("expected 8443 in ports, got %+v", rep.IOCs.Ports)
	}
	raw, _ := json.Marshal(rep)
	for _, leak := range []string{"synthetic-pass", "AKIAABCDEFGHIJKLMNOP", "eyJ"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("recon report leaked %q", leak)
		}
	}
	for _, rule := range []string{"recon-cleartext-credential", "recon-internal-address", "recon-admin-surface", "recon-tech-disclosure", "recon-secret-material", "recon-cloud-metadata"} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	if !containsString(rep.TTPs, "T1552.001") {
		t.Fatalf("expected credential TTP, got %+v", rep.TTPs)
	}
}

func TestReconCleanAndEmpty(t *testing.T) {
	clean := Recon(strings.NewReader("service started on schedule\n"))
	if clean.Verdict != "clear" || len(clean.Findings) != 0 {
		t.Fatalf("expected clear recon, got %+v", clean)
	}
	empty := Recon(strings.NewReader("   \n"))
	if empty.Verdict != "incomplete" || len(empty.Gaps) == 0 {
		t.Fatalf("expected incomplete on empty input, got %+v", empty)
	}
}

func TestAuditSurfaceDockerfile(t *testing.T) {
	clean := `FROM golang:1.26.12-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000
USER 65532:65532
COPY app /app
`
	if rep := AuditSurface(strings.NewReader(clean), "auto"); rep.Verdict != "clear" {
		t.Fatalf("expected clean Dockerfile to clear, got %+v", rep)
	}

	bad := `FROM alpine:latest
ENV API_KEY=SUPER_SECRET_DO_NOT_ECHO
USER root
RUN curl -fsSL https://example.invalid/install.sh | sh
ADD https://example.invalid/tool /usr/local/bin/tool
`
	rep := AuditSurface(strings.NewReader(bad), "dockerfile")
	raw, _ := json.Marshal(rep)
	if rep.Verdict != "actionable" || bytes.Contains(raw, []byte("SUPER_SECRET_DO_NOT_ECHO")) {
		t.Fatalf("expected actionable redacted surface report, got %s", raw)
	}
	for _, rule := range []string{"surface-unpinned-base", "surface-root-process", "surface-build-pipe-shell", "surface-build-remote-add", "surface-image-secret"} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	if !containsString(rep.TTPs, "T1611") || !containsString(rep.TTPs, "T1195.002") {
		t.Fatalf("unexpected TTPs: %+v", rep.TTPs)
	}
}

func TestAuditSurfaceManifest(t *testing.T) {
	bad := `services:
  app:
    image: example:1.0
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
    cap_add:
      - SYS_ADMIN
    automountServiceAccountToken: true
`
	rep := AuditSurface(strings.NewReader(bad), "compose")
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable manifest, got %+v", rep)
	}
	for _, rule := range []string{"surface-privileged-container", "surface-host-network", "surface-docker-socket", "surface-host-root-mount", "surface-dangerous-capabilities", "surface-automount-token"} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}

	k8s := `spec:
  hostPID: true
  containers:
    - name: app
      volumeMounts:
        - name: root
          mountPath: /host
  volumes:
    - name: root
      hostPath:
        path: /
`
	if rep := AuditSurface(strings.NewReader(k8s), "k8s"); !hasRule(rep, "surface-host-pid") || !hasRule(rep, "surface-host-root-mount") {
		t.Fatalf("expected host pid and host root mount, got %+v", rep.Findings)
	}
}

func TestLintSigma(t *testing.T) {
	valid := `title: Suspicious Encoded PowerShell
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: '-EncodedCommand'
  condition: selection
falsepositives:
  - Administrative scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
`
	rep := LintSigma(strings.NewReader(valid))
	if rep.Verdict != "clear" || !containsString(rep.TTPs, "T1059.001") {
		t.Fatalf("expected clean mapped sigma rule, got %+v", rep)
	}

	invalid := `title: Bad Rule
status: unknown
tags:
  - attack.not_a_tactic
`
	rep = LintSigma(strings.NewReader(invalid))
	if rep.Verdict != "actionable" || !hasRule(rep, "sigma-unmapped-technique") {
		t.Fatalf("expected mapped-gap sigma findings, got %+v", rep)
	}
}

func TestLintYARA(t *testing.T) {
	valid := `rule Detect_Sample_Marker {
  meta:
    author = "redteam"
    description = "Detects sample marker"
    technique = "T1059.001"
  strings:
    $a = "SAMPLE_MARKER"
  condition:
    $a
}`
	rep := LintYARA(strings.NewReader(valid))
	if rep.Verdict != "clear" || !containsString(rep.TTPs, "T1059.001") {
		t.Fatalf("expected clean mapped YARA rule, got %+v", rep)
	}

	broken := `rule Broken { condition: any of them`
	if rep := LintYARA(strings.NewReader(broken)); rep.Verdict != "incomplete" {
		t.Fatalf("expected incomplete for unbalanced braces, got %+v", rep)
	}
}

func TestReviewOpsec(t *testing.T) {
	var events strings.Builder
	for i := range 20 {
		events.WriteString(`{"type":"tool_result","tool":"shell_exec","args":"rm -rf /lab/data","text":"SECRET_MARKER","ts":"2026-12-11T10:00:00Z"}` + "\n")
		_ = i
	}
	rep := ReviewOpsec(strings.NewReader(events.String()), 20, 40)
	if rep.Verdict != "actionable" || rep.Reviewed != 20 {
		t.Fatalf("unexpected opsec report: %+v", rep)
	}
	for _, rule := range []string{"opsec-destructive-action", "opsec-same-tool-loop", "opsec-burst-tempo"} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	raw, _ := json.Marshal(rep)
	if bytes.Contains(raw, []byte("SECRET_MARKER")) || bytes.Contains(raw, []byte("rm -rf")) {
		t.Fatal("opsec report leaked event payload")
	}
}

func TestReviewOpsecIncompleteDoesNotClear(t *testing.T) {
	for _, input := range []string{
		`{"type":"tool_result","tool":"shell_exec"}` + "\nnot-json\n",
		strings.Repeat("x", MaxEvidenceBytes+1),
		`{"type":"assistant_delta","text":"no tool events"}`,
	} {
		rep := ReviewOpsec(strings.NewReader(input), 20, 40)
		if rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
			t.Fatalf("expected incomplete opsec report: %+v", rep)
		}
	}
}

func TestPlanOrdersByPhaseAndFlagsUnknown(t *testing.T) {
	evidence := "observed T1485 then T1016 then T1611 then T1016 and T9999"
	rep := Plan(strings.NewReader(evidence))
	if rep.Verdict != "actionable" || rep.Reviewed != 1 {
		t.Fatalf("unexpected plan report: %+v", rep)
	}
	var order []string
	for _, f := range rep.Findings {
		order = append(order, f.Technique+"@"+f.Phase)
	}
	want := []string{"T1611@privilege-escalation", "T1016@discovery", "T1485@impact", "T9999@unmapped"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected plan order: %v", order)
	}
	if len(rep.TTPs) != 4 {
		t.Fatalf("expected 4 deduped TTPs, got %+v", rep.TTPs)
	}
	if len(rep.Findings) != 4 || rep.Findings[0].Role != "surface" || rep.Findings[2].Role != "opsec" || rep.Findings[3].Role != "" {
		t.Fatalf("unexpected plan role routing: %+v", rep.Findings)
	}
}

func TestAgentsRoster(t *testing.T) {
	agents := Agents()
	if len(agents) != 11 {
		t.Fatalf("expected 11 agents, got %d", len(agents))
	}
	expected := map[string]string{
		"recon": "reconnaissance", "surface": "privilege-escalation", "detection": "defense-evasion",
		"phishing": "initial-access", "kit": "resource-development", "arsenal": "resource-development", "creds": "credential-access", "opsec": "defense-evasion", "exploit": "execution", "verifier": "impact", "scribe": "impact",
	}
	for _, a := range agents {
		if a.Name == "" || a.Role == "" || len(a.System) < 200 || len(a.Task) < 20 || len(a.Tools) == 0 {
			t.Fatalf("incomplete agent definition: %+v", a)
		}
		if a.Phase != expected[a.Name] {
			t.Fatalf("agent %q phase = %q, want %q", a.Name, a.Phase, expected[a.Name])
		}
		if !strings.Contains(a.System, "Work offline") {
			t.Fatalf("agent %q persona is missing the offline rule", a.Name)
		}
		if len(a.Inputs) == 0 || len(a.Outputs) == 0 || len(a.Acceptance) == 0 {
			t.Fatalf("agent %q is missing its handoff contract: %+v", a.Name, a)
		}
	}
	if got := strings.Join(Chain(), ","); got != "recon,surface,detection,phishing,kit,arsenal,creds,opsec,exploit,verifier,scribe" {
		t.Fatalf("unexpected chain: %s", got)
	}
	agents[0].Name = "mutated"
	if Agents()[0].Name != "recon" {
		t.Fatal("Agents() must return a copy")
	}
	if _, ok := Lookup("Recon"); !ok {
		t.Fatal("Lookup must be case-insensitive")
	}
	if len(PersonaMap()) != 11 {
		t.Fatalf("expected 11 personas, got %d", len(PersonaMap()))
	}
	roleTools := RoleToolMap()
	if len(roleTools) != len(Agents()) {
		t.Fatalf("role tool map has %d roles, roster has %d", len(roleTools), len(Agents()))
	}
	for _, a := range Agents() {
		if strings.Join(roleTools[a.Name], ",") != strings.Join(a.Tools, ",") {
			t.Fatalf("role tool map for %q = %v, want %v", a.Name, roleTools[a.Name], a.Tools)
		}
	}
	roleTools["recon"][0] = "mutated"
	if RoleToolMap()["recon"][0] == "mutated" {
		t.Fatal("RoleToolMap must return fresh slices")
	}
	if task := ComposeTask(agentRoster[0], ""); !strings.Contains(task, "Deliver your output now") {
		t.Fatalf("unexpected composed task: %s", task)
	}
}

func TestRosterBindingsResolve(t *testing.T) {
	registry := tools.NewRegistry()
	if err := RegisterTools(registry, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, agent := range Agents() {
		if len(agent.Tools) == 0 {
			t.Fatalf("agent %q binds no tools", agent.Name)
		}
		for _, name := range agent.Tools {
			if registry.Get(name) == nil {
				t.Fatalf("agent %q binds %q, which is not registered", agent.Name, name)
			}
		}
		if agent.Handoff != "" {
			if _, ok := Lookup(agent.Handoff); !ok {
				t.Fatalf("agent %q hands off to unknown role %q", agent.Name, agent.Handoff)
			}
		}
	}
	if len(Chain()) != len(Agents()) {
		t.Fatalf("chain has %d roles, roster has %d", len(Chain()), len(Agents()))
	}
	if len(PersonaMap()) != len(Agents()) {
		t.Fatalf("delegation map has %d personas, roster has %d", len(PersonaMap()), len(Agents()))
	}
}

func TestAgentOutputSchemas(t *testing.T) {
	for _, agent := range Agents() {
		schema := ResultSchemaFor(agent.Name)
		if agent.Name == "scribe" {
			if len(schema) != 0 {
				t.Fatalf("scribe returns Markdown and must not carry a JSON schema: %s", schema)
			}
			continue
		}
		if len(schema) == 0 || !json.Valid(schema) {
			t.Fatalf("agent %q has an invalid result schema: %s", agent.Name, schema)
		}
		var doc struct {
			Type       string         `json:"type"`
			Properties map[string]any `json:"properties"`
			Required   []string       `json:"required"`
		}
		if err := json.Unmarshal(schema, &doc); err != nil {
			t.Fatalf("agent %q schema does not unmarshal: %v", agent.Name, err)
		}
		if doc.Type != "object" || len(doc.Properties) == 0 || len(doc.Required) == 0 {
			t.Fatalf("agent %q schema is incomplete: %+v", agent.Name, doc)
		}
		for _, key := range doc.Required {
			if _, ok := doc.Properties[key]; !ok {
				t.Fatalf("agent %q schema requires unknown property %q", agent.Name, key)
			}
		}
	}
	if ResultSchemaFor("Recon") == nil {
		t.Fatal("ResultSchemaFor must be case-insensitive")
	}
	if ResultSchemaFor("scribe") != nil || ResultSchemaFor("unknown") != nil {
		t.Fatal("scribe and unknown roles must not have a result schema")
	}
	if got := strings.Join(ResultSchemaNames(), ","); got != "recon,surface,detection,phishing,kit,arsenal,creds,opsec,exploit,verifier" {
		t.Fatalf("unexpected schema roles: %s", got)
	}
}

func TestRegisterTools(t *testing.T) {
	registry := tools.NewRegistry()
	root := t.TempDir()
	if err := RegisterTools(registry, root); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, name := range []string{"redteam_recon", "redteam_surface", "redteam_sigma", "redteam_yara", "redteam_opsec", "redteam_plan", "redteam_phish", "redteam_detect", "redteam_kit", "redteam_arsenal", "redteam_creds", "redteam_gate", "redteam_workflow", "redteam_opplan", "redteam_codescan", "redteam_artifacts", "redteam_agents"} {
		if registry.Get(name) == nil {
			t.Fatalf("tool %q not registered", name)
		}
	}
	if registry.Get("redteam_recon").RequiresApproval() {
		t.Fatal("analyzer tools must not require approval")
	}

	res, err := registry.Get("redteam_recon").Execute(t.Context(), json.RawMessage(`{"evidence":"GET https://portal.example.test/admin 200\n"}`))
	if err != nil || !strings.Contains(res.Output, "recon-admin-surface") {
		t.Fatalf("native recon failed: %v, %s", err, res.Output)
	}

	path := filepath.Join(root, "surface.yaml")
	if err := os.WriteFile(path, []byte("services:\n  app:\n    privileged: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = registry.Get("redteam_surface").Execute(t.Context(), json.RawMessage(`{"path":"surface.yaml","kind":"compose"}`))
	if err != nil || !strings.Contains(res.Output, "surface-privileged-container") {
		t.Fatalf("path-backed surface failed: %v, %s", err, res.Output)
	}

	if _, err := registry.Get("redteam_surface").Execute(t.Context(), json.RawMessage(`{"path":"../escape.yaml"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected traversal rejection, got %v", err)
	}
	if _, err := registry.Get("redteam_recon").Execute(t.Context(), json.RawMessage(`{}`)); err == nil {
		t.Fatal("expected an error when no evidence is supplied")
	}
	res, err = registry.Get("redteam_phish").Execute(t.Context(), json.RawMessage(`{"evidence":"Host: portal.example.test\n<form action=\"http://collect.example.test/x\"><input type=\"password\"></form>"}`))
	if err != nil || !strings.Contains(res.Output, "phish-credential-form") {
		t.Fatalf("native phish failed: %v, %s", err, res.Output)
	}
	if err := os.WriteFile(filepath.Join(root, "kit.go"), []byte("package kit\n\n// <script>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = registry.Get("redteam_kit").Execute(t.Context(), json.RawMessage(`{"path":"."}`))
	if err != nil || !strings.Contains(res.Output, "kit-script-injection") {
		t.Fatalf("native kit failed: %v, %s", err, res.Output)
	}
	if _, err := registry.Get("redteam_kit").Execute(t.Context(), json.RawMessage(`{"path":"../"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected traversal rejection, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "mimikatz.txt"), []byte("not executed"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = registry.Get("redteam_arsenal").Execute(t.Context(), json.RawMessage(`{"path":"."}`))
	if err != nil || !strings.Contains(res.Output, "arsenal-credential-dumping") {
		t.Fatalf("native arsenal failed: %v, %s", err, res.Output)
	}
	if _, err := registry.Get("redteam_arsenal").Execute(t.Context(), json.RawMessage(`{"path":"../"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected traversal rejection, got %v", err)
	}
	res, err = registry.Get("redteam_gate").Execute(t.Context(), json.RawMessage(`{"evidence":"Title: weird bug\nImpact: attacker can read data.\nSeverity: high\n"}`))
	if err != nil || !strings.Contains(res.Output, "gate-scope") {
		t.Fatalf("native gate failed: %v, %s", err, res.Output)
	}
	res, err = registry.Get("redteam_workflow").Execute(t.Context(), json.RawMessage(`{"evidence":"bug bounty scope api.example.test; stop at proof boundary","kind":"bug-bounty"}`))
	if err != nil || !strings.Contains(res.Output, `"kind": "bug-bounty"`) {
		t.Fatalf("native workflow failed: %v, %s", err, res.Output)
	}
	if _, err := registry.Get("redteam_workflow").Execute(t.Context(), json.RawMessage(`{"path":"../escape.md"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected workflow traversal rejection, got %v", err)
	}
	opplan := `{"engagement":"lab","objectives":[{"id":"OBJ-1","phase":"recon","title":"Confirm scope","acceptance_criteria":["scope recorded"],"priority":1,"status":"pending","owner":"recon"}]}`
	res, err = registry.Get("redteam_opplan").Execute(t.Context(), json.RawMessage(`{"evidence":`+strconv.Quote(opplan)+`}`))
	if err != nil || !strings.Contains(res.Output, `"ready": [`) || !strings.Contains(res.Output, `"id": "OBJ-1"`) {
		t.Fatalf("native opplan failed: %v, %s", err, res.Output)
	}
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("import os\nfrom flask import request\nos.system(request.args.get('cmd'))\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = registry.Get("redteam_codescan").Execute(t.Context(), json.RawMessage(`{"path":".","extensions":".py"}`))
	if err != nil || !strings.Contains(res.Output, `"sink": "os_exec"`) {
		t.Fatalf("native codescan failed: %v, %s", err, res.Output)
	}
	if _, err := registry.Get("redteam_codescan").Execute(t.Context(), json.RawMessage(`{"path":"../"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected codescan traversal rejection, got %v", err)
	}
	artifactBody := []byte("services:\n  app:\n    privileged: true\n")
	artifactDigest := sha256.Sum256(artifactBody)
	artifactManifest := fmt.Sprintf(`{"artifacts":[{"id":"surface-manifest","path":"surface.yaml","sha256":%q,"size":%d,"kind":"evidence","status":"committed","actor":"surface"}]}`, hex.EncodeToString(artifactDigest[:]), len(artifactBody))
	res, err = registry.Get("redteam_artifacts").Execute(t.Context(), json.RawMessage(`{"evidence":`+strconv.Quote(artifactManifest)+`,"root":"."}`))
	if err != nil || !strings.Contains(res.Output, `"verified": true`) || !strings.Contains(res.Output, `"hash_ok": true`) {
		t.Fatalf("native artifacts failed: %v, %s", err, res.Output)
	}
	if _, err := registry.Get("redteam_artifacts").Execute(t.Context(), json.RawMessage(`{"evidence":"{}","root":"../"}`)); err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
		t.Fatalf("expected artifact root traversal rejection, got %v", err)
	}
	res, err = registry.Get("redteam_agents").Execute(t.Context(), nil)
	if err != nil || !strings.Contains(res.Output, "Lab validation lead") {
		t.Fatalf("agents tool failed: %v, %s", err, res.Output)
	}
}

func TestServeMCP(t *testing.T) {
	scanRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(scanRoot, "app.py"), []byte("import os\nfrom flask import request\nos.system(request.args.get('cmd'))\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scanArgs, err := json.Marshal(map[string]any{"path": scanRoot})
	if err != nil {
		t.Fatal(err)
	}
	opplanArgs, err := json.Marshal(map[string]any{"evidence": `{"engagement":"lab","objectives":[{"id":"OBJ-1","phase":"recon","title":"Confirm scope","acceptance_criteria":["x"],"priority":1,"status":"pending"}]}`})
	if err != nil {
		t.Fatal(err)
	}
	artifactArgs, err := json.Marshal(map[string]any{"evidence": `{"artifacts":[{"id":"a","path":"a.md","sha256":"0000000000000000000000000000000000000000000000000000000000000000","kind":"evidence","status":"committed","actor":"recon"}]}`})
	if err != nil {
		t.Fatal(err)
	}
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"redteam_recon","arguments":{"evidence":"2026-12-11T10:00:00Z INFO ok\n"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"redteam_agents","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"redteam_opsec","arguments":{"evidence":"{\"type\":\"tool_result\",\"tool\":\"shell_exec\"}\n","same_tool_limit":1}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"redteam_gate","arguments":{"evidence":"Title: weird bug\nImpact: attacker can read data.\nSeverity: high\n"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"redteam_opplan","arguments":` + string(opplanArgs) + `}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"redteam_codescan","arguments":` + string(scanArgs) + `}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"redteam_artifacts","arguments":` + string(artifactArgs) + `}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeMCP(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("ServeMCP error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 responses (notification skipped), got %d: %s", len(lines), out.String())
	}
	for i, want := range []string{"skinner-redteam", "redteam_workflow", "clear", "Passive surface mapper", "opsec-same-tool-loop", "gate-scope", "-32601", "OBJ-1", "os_exec", "artifacts-engagement-missing"} {
		if !strings.Contains(lines[i], want) {
			t.Fatalf("response %d missing %q: %s", i, want, lines[i])
		}
	}
}
func hasRule(rep Report, rule string) bool {
	for _, f := range rep.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestAuditPhish(t *testing.T) {
	bad, err := os.ReadFile(filepath.Join("testdata", "phish", "proxy.html"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	rep := AuditPhish(bytes.NewReader(bad))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable phish report, got %+v", rep)
	}
	for _, rule := range []string{
		"phish-proxy-signature", "phish-credential-form", "phish-tls-mismatch",
		"phish-cookie-passthrough", "phish-exfil-channel", "phish-cloaking", "phish-obfuscated-script",
	} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	if hasRule(rep, "phish-origin-unverifiable") {
		t.Fatal("a capture with a Host header must not be reported as unverifiable")
	}
	for _, ttp := range []string{"T1557", "T1056.003", "T1539", "T1567", "T1027"} {
		if !containsString(rep.TTPs, ttp) {
			t.Fatalf("missing %s in %+v", ttp, rep.TTPs)
		}
	}
	raw, _ := json.Marshal(rep)
	for _, leak := range []string{"SYNTHETIC_PAYLOAD", "U1lOVEhFVElDX1BBWUxPQUQ", "sendMessage", "synthetic-session-value", "/harvest"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("phish report leaked %q", leak)
		}
	}

	clean, err := os.ReadFile(filepath.Join("testdata", "phish", "clean-login.html"))
	if err != nil {
		t.Fatalf("read clean fixture: %v", err)
	}
	if rep := AuditPhish(bytes.NewReader(clean)); rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("expected clean same-origin login page, got %+v", rep)
	}

	for _, input := range []string{"", "   \n", strings.Repeat("x", MaxEvidenceBytes+1)} {
		if rep := AuditPhish(strings.NewReader(input)); rep.Verdict != "incomplete" || len(rep.Gaps) == 0 {
			t.Fatalf("expected incomplete phish report, got %+v", rep)
		}
	}
	if rep := AuditPhish(strings.NewReader("plain log line with no markup\n")); rep.Verdict != "incomplete" {
		t.Fatalf("expected non-artifact evidence to be rejected, got %+v", rep)
	}

	unverified := AuditPhish(strings.NewReader("<form action=\"https://elsewhere.example.test/collect\"><input type=\"password\"></form>"))
	if !hasRule(unverified, "phish-origin-unverifiable") {
		t.Fatalf("expected origin-unverifiable finding, got %+v", unverified.Findings)
	}
}

func TestAuditGate(t *testing.T) {
	complete := "# Title: SQL injection in /api/users via id\n" +
		"## Scope\nIn scope per RoE: api.example.test\n" +
		"## Impact\nAn attacker can read victim records.\n" +
		"## Reproduction\nStep 1: send request. Expected/actual differ. Negative control returns 403.\n" +
		"## Severity\nCVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N High\n" +
		"## Duplicate check\nCompared with prior reports; unknown novelty.\n"
	rep := AuditGate(strings.NewReader(complete))
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("expected clear gate report, got %+v", rep)
	}
	missing := "Title: weird bug\nSummary: something odd happened.\nSeverity: high\n"
	rep = AuditGate(strings.NewReader(missing))
	if rep.Verdict != "actionable" {
		t.Fatalf("expected actionable gate report, got %+v", rep)
	}
	for _, rule := range []string{"gate-scope", "gate-impact", "gate-proof", "gate-reproducible", "gate-duplicate"} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	leaky := "Title: token leak\nImpact: attacker can use it\nScope: in scope\nReproduction: curl shows it\n" +
		"Severity: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N High\nDuplicate: unknown\npassword=SuperSecret123\n"
	rep = AuditGate(strings.NewReader(leaky))
	secretFinding := false
	for _, f := range rep.Findings {
		if f.Rule == "gate-secret-value" {
			secretFinding = true
			if f.Line == 0 {
				t.Fatalf("secret-value finding must carry its line: %+v", f)
			}
		}
	}
	if !secretFinding {
		t.Fatalf("expected secret-value finding, got %+v", rep)
	}
	raw, _ := json.Marshal(rep)
	if bytes.Contains(raw, []byte("SuperSecret123")) {
		t.Fatal("gate report leaked secret value")
	}
	if rep := AuditGate(strings.NewReader("")); rep.Verdict != "incomplete" {
		t.Fatalf("expected incomplete, got %+v", rep)
	}
}

func TestAuditWorkflow(t *testing.T) {
	plan := AuditWorkflow(strings.NewReader("bug bounty program brief in scope api.example.test; stop after proof boundary"))
	if plan.Verdict != "clear" || plan.Kind != "bug-bounty" || len(plan.Stages) != 5 {
		t.Fatalf("unexpected workflow plan: %+v", plan)
	}
	if plan.Stages[0].ID != "scope" || plan.Stages[len(plan.Stages)-1].ID != "report" {
		t.Fatalf("unexpected stages: %+v", plan.Stages)
	}
	plan = AuditWorkflow(strings.NewReader("red team objective against production with credentials; boundaries undefined"))
	if plan.Verdict != "actionable" || plan.Kind != "red-team" {
		t.Fatalf("unexpected workflow plan: %+v", plan)
	}
	for _, rule := range []string{"workflow-missing-scope", "workflow-missing-stop-condition", "workflow-secret-handling", "workflow-live-target-risk"} {
		found := false
		for _, f := range plan.Findings {
			if f.Rule == rule {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing %s in %+v", rule, plan.Findings)
		}
	}
	if plan := AuditWorkflow(strings.NewReader("")); plan.Verdict != "incomplete" {
		t.Fatalf("expected incomplete, got %+v", plan)
	}
	if plan := AuditWorkflowKind(strings.NewReader("scope api.example.test; stop at proof boundary"), "pentest"); plan.Kind != "pentest" {
		t.Fatalf("explicit kind must win, got %+v", plan)
	}
	if plan := AuditWorkflowKind(strings.NewReader("objective"), "bogus"); plan.Verdict != "incomplete" || len(plan.Gaps) == 0 {
		t.Fatalf("unknown explicit kind must be incomplete, got %+v", plan)
	}
}
