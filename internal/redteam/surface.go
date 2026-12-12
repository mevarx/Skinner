package redteam

import (
	"io"
	"regexp"
	"strings"
)

var reSecretEnvName = regexp.MustCompile(`(?i)^(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[= ]`)

// AuditSurface performs an offline offensive audit of a Dockerfile,
// docker-compose file, or Kubernetes manifest. Each finding names the
// exploitation primitive the configuration enables.
func AuditSurface(in io.Reader, kind string) Report {
	report := Report{Check: "surface", Findings: []Finding{}}
	raw, err := readBounded(in, MaxEvidenceBytes)
	if err != nil {
		report.Gaps = []string{err.Error()}
		finalizeVerdict(&report)
		return report
	}

	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || kind == "auto" {
		kind = detectManifestKind(raw)
	}

	switch kind {
	case "dockerfile":
		auditDockerfile(raw, &report)
	case "compose", "k8s", "manifest":
		auditContainerManifest(raw, &report)
	default:
		report.Gaps = append(report.Gaps, "unsupported surface target kind; use auto, dockerfile, compose, or k8s")
	}

	finalizeVerdict(&report)
	return report
}

func detectManifestKind(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			return "dockerfile"
		}
		break
	}
	return "manifest"
}

func auditDockerfile(raw string, report *Report) {
	hasNonRootUser := false
	hasFrom := false
	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		report.Reviewed++
		upper := strings.ToUpper(trimmed)
		lower := strings.ToLower(trimmed)

		switch {
		case strings.HasPrefix(upper, "FROM "):
			hasFrom = true
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				img := fields[1]
				if img != "scratch" && !strings.Contains(img, "@sha256:") && (!strings.Contains(img, ":") || strings.HasSuffix(strings.ToLower(img), ":latest")) {
					report.Findings = append(report.Findings, Finding{
						Rule: "surface-unpinned-base", Line: lineNum, Severity: "medium",
						Phase: "resource-development", Technique: "T1195.002",
						Remediation: "Pin the base image to an immutable digest before building offensive tooling so a moved tag cannot swap your build.",
					})
				}
			}
		case strings.HasPrefix(upper, "USER "):
			user := strings.TrimSpace(trimmed[5:])
			if user == "root" || user == "0" || strings.HasPrefix(user, "root:") || strings.HasPrefix(user, "0:") {
				hasNonRootUser = false
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-root-process", Line: lineNum, Severity: "high",
					Phase: "privilege-escalation", Technique: "T1611",
					Remediation: "A root container process widens the escape surface; validate kernel exploit paths only on an isolated lab node.",
				})
			} else if user != "" {
				hasNonRootUser = true
			}
		case strings.HasPrefix(upper, "RUN "):
			if (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ")) &&
				(strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash")) {
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-build-pipe-shell", Line: lineNum, Severity: "high",
					Phase: "resource-development", Technique: "T1195.002",
					Remediation: "Freeze the remote script, hash it, and bake it from a verified layer so the build cannot be swapped underneath you.",
				})
			}
		case strings.HasPrefix(upper, "ADD "):
			if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-build-remote-add", Line: lineNum, Severity: "medium",
					Phase: "resource-development", Technique: "T1105",
					Remediation: "Stage remote tooling through one controlled lab channel with checksum verification instead of ADD from a live URL.",
				})
			}
		}

		if reSecretEnvName.MatchString(trimmed) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-image-secret", Line: lineNum, Severity: "critical",
				Phase: "credential-access", Technique: "T1552.001",
				Remediation: "The secret is baked into an image layer and recoverable from history; treat it as burned, rotate it, and inject at runtime.",
			})
		}
	}

	if hasFrom && !hasNonRootUser {
		report.Findings = append(report.Findings, Finding{
			Rule: "surface-missing-nonroot-user", Severity: "medium",
			Phase: "privilege-escalation", Technique: "T1611",
			Remediation: "Add a non-root USER before the final entrypoint so the default payload runs with the least host reach.",
		})
	}
}

func auditContainerManifest(raw string, report *Report) {
	hostPathPending := false
	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		report.Reviewed++
		lower := strings.ToLower(trimmed)

		if hostPathPending && strings.HasPrefix(lower, "path:") {
			value := strings.Trim(strings.TrimSpace(strings.TrimPrefix(lower, "path:")), `"'`)
			if value == "/" {
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-host-root-mount", Line: lineNum, Severity: "critical",
					Phase: "privilege-escalation", Technique: "T1611",
					Remediation: "Mounting the host root exposes every file and device; prove read/write reach in a snapshot-backed lab node only.",
				})
			}
		}
		hostPathPending = lower == "hostpath:"

		switch {
		case strings.Contains(lower, "privileged: true"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-privileged-container", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Privileged mode removes seccomp and device isolation; enumerate reachable host devices and mounts in an isolated lab node.",
			})
		case strings.Contains(lower, "network_mode: host") || strings.Contains(lower, "hostnetwork: true"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-network", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Host networking lands the payload in the node's namespace; use it to reach services the pod network hides, lab only.",
			})
		case strings.Contains(lower, "pid: host") || strings.Contains(lower, "hostpid: true"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-pid", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Host PID sharing exposes node processes; map credential-bearing processes from inside the lab container.",
			})
		case strings.Contains(lower, "/var/run/docker.sock"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-docker-socket", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "A mounted runtime socket is root-equivalent host control; demonstrate a benign container-spawn proof in the lab.",
			})
		case strings.Contains(lower, "sys_admin") || strings.Contains(lower, "net_admin") ||
			(strings.Contains(lower, "cap_") && strings.Contains(lower, "all")) ||
			strings.TrimSpace(strings.TrimPrefix(lower, "-")) == "all":
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-dangerous-capabilities", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "SYS_ADMIN and NET_ADMIN open mount and packet paths; list each capability's concrete escape use before testing.",
			})
		case strings.Contains(lower, "automountserviceaccounttoken: true"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-automount-token", Line: lineNum, Severity: "high",
				Phase: "credential-access", Technique: "T1528",
				Remediation: "Auto-mounted workload tokens are readable from inside the pod; record token scope, never the token.",
			})
		case strings.Contains(lower, "/:/"):
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-root-mount", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Mounting the host root exposes every file and device; prove read/write reach in a snapshot-backed lab node only.",
			})
		}
	}
}
