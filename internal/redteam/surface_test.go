package redteam

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditSurfaceDockerfileStagesAndPinning(t *testing.T) {
	multistage := strings.Join([]string{
		"FROM golang:1.22 AS build",
		"USER 1000",
		"RUN go build ./...",
		"",
		"FROM --platform=linux/amd64 registry.local:5000/team/app",
		"COPY --from=build /app /app",
	}, "\n")
	rep := AuditSurface(strings.NewReader(multistage), "dockerfile")
	if !hasRule(rep, "surface-unpinned-base") {
		t.Fatalf("tagless image behind a registry port and FROM flag must be unpinned: %+v", rep.Findings)
	}
	if !hasRule(rep, "surface-missing-nonroot-user") {
		t.Fatalf("non-root USER in an earlier stage must not satisfy the final stage: %+v", rep.Findings)
	}

	pinned := strings.Join([]string{
		"FROM --platform=linux/amd64 registry.local:5000/team/app:1.2",
		"USER 1000",
	}, "\n")
	rep = AuditSurface(strings.NewReader(pinned), "dockerfile")
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("pinned multi-component image with final non-root user should clear: %+v", rep.Findings)
	}

	scratch := "FROM scratch\nCOPY app /app\n"
	rep = AuditSurface(strings.NewReader(scratch), "dockerfile")
	if hasRule(rep, "surface-unpinned-base") {
		t.Fatalf("scratch base must not be flagged unpinned: %+v", rep.Findings)
	}
}

func TestAuditSurfaceDockerfilePipeAndEnv(t *testing.T) {
	raw := strings.Join([]string{
		"FROM alpine:3.19",
		"USER 1000",
		"ENV FOO=1 DB_PASSWORD=hunter2",
		"ENV API_TOKEN=${API_TOKEN}",
		"ENV PASSWORD_FILE=/run/secrets/pw",
		"ENV DB_PASSWORD=changeme",
		"RUN echo aGVsbG8= | base64 -d |sh",
		"ARG SIGNING_TOKEN=literal-token-value",
	}, "\n")
	rep := AuditSurface(strings.NewReader(raw), "dockerfile")
	secrets := 0
	for _, f := range rep.Findings {
		switch f.Rule {
		case "surface-image-secret":
			secrets++
		}
	}
	if secrets != 2 {
		t.Fatalf("expected two literal secret env lines (multi-var and ARG), got %d in %+v", secrets, rep.Findings)
	}
	if !hasRule(rep, "surface-build-pipe-shell") {
		t.Fatalf("space-less base64 pipe to sh must be flagged: %+v", rep.Findings)
	}
	encoded, _ := json.Marshal(rep)
	for _, leak := range []string{"hunter2", "literal-token-value", "aGVsbG8="} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("surface report leaked %q: %s", leak, encoded)
		}
	}
}

func TestAuditSurfaceManifestHardening(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  app:",
		"    image: example:1.0",
		"    privileged:   \"true\"",
		"    network_mode: \"host\"",
		"    pid: \"host\"",
		"    ipc: host",
		"    userns_mode: host",
		"    cap_add: [ALL]",
		"    security_opt:",
		"      - seccomp:unconfined",
		"    volumes:",
		"      - type: bind",
		"        source: /",
		"        target: /host",
		"    environment:",
		"      - DB_PASSWORD=hunter2",
		"      - API_TOKEN=${API_TOKEN}",
	}, "\n")
	rep := AuditSurface(strings.NewReader(compose), "compose")
	for _, rule := range []string{
		"surface-privileged-container", "surface-host-network", "surface-host-pid",
		"surface-host-ipc", "surface-host-userns", "surface-dangerous-capabilities",
		"surface-unconfined-profile", "surface-host-root-mount", "surface-plaintext-secret",
	} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	encoded, _ := json.Marshal(rep)
	if strings.Contains(string(encoded), "hunter2") {
		t.Fatalf("compose report leaked secret: %s", encoded)
	}

	k8s := strings.Join([]string{
		"apiVersion: v1",
		"kind: Pod",
		"spec:",
		"  hostIPC: true",
		"  containers:",
		"    - name: app",
		"      securityContext:",
		"        allowPrivilegeEscalation: true",
		"        runAsUser: 0",
		"        readOnlyRootFilesystem: false",
		"        procMount: Unmasked",
		"      env:",
		"        - name: DB_PASSWORD",
		"          value: hunter2",
		"        - name: SAFE_SECRET",
		"          valueFrom:",
		"            secretKeyRef:",
		"              name: app-secret",
		"              key: token",
		"  volumes:",
		"    - name: root",
		"      hostPath:",
		"        type: Directory",
		"        path: \"/\"",
	}, "\n")
	rep = AuditSurface(strings.NewReader(k8s), "k8s")
	for _, rule := range []string{
		"surface-host-ipc", "surface-privilege-escalation-allowed", "surface-root-user-config",
		"surface-writable-rootfs", "surface-proc-unmasked", "surface-host-root-mount",
		"surface-plaintext-secret",
	} {
		if !hasRule(rep, rule) {
			t.Fatalf("missing %s in %+v", rule, rep.Findings)
		}
	}
	plain := 0
	for _, f := range rep.Findings {
		if f.Rule == "surface-plaintext-secret" {
			plain++
		}
	}
	if plain != 1 {
		t.Fatalf("secretKeyRef env must not be reported as plaintext; got %d plaintext findings: %+v", plain, rep.Findings)
	}
}

func TestAuditSurfaceManifestSafeValues(t *testing.T) {
	safe := strings.Join([]string{
		"services:",
		"  app:",
		"    image: example:1.0",
		"    read_only: true",
		"    cap_drop: [ALL]",
		"    environment:",
		"      - DB_PASSWORD=${DB_PASSWORD}",
		"      - PASSWORD_FILE=/run/secrets/pw",
	}, "\n")
	rep := AuditSurface(strings.NewReader(safe), "compose")
	if rep.Verdict != "clear" || len(rep.Findings) != 0 {
		t.Fatalf("safe manifest produced findings: %+v", rep.Findings)
	}
}
