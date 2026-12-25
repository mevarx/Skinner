package redteam

import (
	"io"
	"regexp"
	"strings"
)

var (
	reSecretEnvKey           = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)`)
	reDockerPipeShell        = regexp.MustCompile(`(?i)(?:\b(?:curl|wget)\b|base64\s+(?:-d|--decode))[^\n]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|a)?sh\b`)
	reManifestPrivileged     = regexp.MustCompile(`(?i)\bprivileged\s*:\s*["']?true\b`)
	reManifestHostNetwork    = regexp.MustCompile(`(?i)(?:\bhostnetwork\s*:\s*["']?true\b|\bnetwork_mode\s*:\s*["']?host\b)`)
	reManifestHostPID        = regexp.MustCompile(`(?i)(?:\bhostpid\s*:\s*["']?true\b|\bpid\s*:\s*["']?host\b)`)
	reManifestHostIPC        = regexp.MustCompile(`(?i)(?:\bhostipc\s*:\s*["']?true\b|\bipc\s*:\s*["']?host\b)`)
	reManifestUserNS         = regexp.MustCompile(`(?i)\buserns_mode\s*:\s*["']?host\b`)
	reManifestPrivEsc        = regexp.MustCompile(`(?i)\ballowprivilegeescalation\s*:\s*["']?true\b`)
	reManifestRunAsRoot      = regexp.MustCompile(`(?i)(?:\brunasuser\s*:\s*["']?0\b|\brunasnonroot\s*:\s*["']?false\b|^\s*user\s*:\s*["']?(?:root|0)(?::\d+)?["']?\s*$)`)
	reManifestWritableRoot   = regexp.MustCompile(`(?i)\breadonlyrootfilesystem\s*:\s*["']?false\b`)
	reManifestProcUnmasked   = regexp.MustCompile(`(?i)\bprocmount\s*:\s*["']?unmasked\b`)
	reManifestUnconfined     = regexp.MustCompile(`(?i)(?:\bseccomp(?:profile)?\s*[:=]\s*["']?unconfined\b|\bapparmor(?:profile)?\s*[:=]\s*["']?unconfined\b)`)
	reManifestDockerSocket   = regexp.MustCompile(`(?i)\bdocker\.sock\b`)
	reManifestAutoToken      = regexp.MustCompile(`(?i)\bautomountserviceaccounttoken\s*:\s*["']?true\b`)
	reManifestHostPathKey    = regexp.MustCompile(`(?i)^hostpath\s*:\s*$`)
	reManifestHostPathInline = regexp.MustCompile(`(?i)^hostpath\s*:\s*\{[^}]*\bpath\s*:\s*["']?/["']?\s*(?:,|\})`)
	reManifestHostPathRoot   = regexp.MustCompile(`(?i)^path\s*:\s*["']?/\s*["']?$`)
	reManifestSourceRoot     = regexp.MustCompile(`(?i)^(?:-\s*)?source\s*:\s*["']?/\s*["']?$`)
)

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
	stageHasFrom := false
	stageHasNonRoot := false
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
			// Each FROM starts a new build stage; a non-root USER in an
			// earlier stage does not apply to the final image.
			stageHasFrom = true
			stageHasNonRoot = false
			if img := dockerFromImage(trimmed); img != "" && !dockerImagePinned(img) {
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-unpinned-base", Line: lineNum, Severity: "medium",
					Phase: "resource-development", Technique: "T1195.002",
					Remediation: "Pin the base image to an immutable digest before building offensive tooling so a moved tag cannot swap your build.",
				})
			}
		case strings.HasPrefix(upper, "USER "):
			user := strings.Trim(strings.TrimSpace(trimmed[5:]), `"'`)
			if user == "root" || user == "0" || strings.HasPrefix(user, "root:") || strings.HasPrefix(user, "0:") {
				stageHasNonRoot = false
				report.Findings = append(report.Findings, Finding{
					Rule: "surface-root-process", Line: lineNum, Severity: "high",
					Phase: "privilege-escalation", Technique: "T1611",
					Remediation: "A root container process widens the escape surface; validate kernel exploit paths only on an isolated lab node.",
				})
			} else if user != "" {
				stageHasNonRoot = true
			}
		case strings.HasPrefix(upper, "RUN "):
			if reDockerPipeShell.MatchString(trimmed) {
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

		if (strings.HasPrefix(upper, "ENV ") || strings.HasPrefix(upper, "ARG ")) && dockerLineHasSecret(trimmed) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-image-secret", Line: lineNum, Severity: "critical",
				Phase: "credential-access", Technique: "T1552.001",
				Remediation: "The secret is baked into an image layer and recoverable from history; treat it as burned, rotate it, and inject at runtime.",
			})
		}
	}

	if stageHasFrom && !stageHasNonRoot {
		report.Findings = append(report.Findings, Finding{
			Rule: "surface-missing-nonroot-user", Severity: "medium",
			Phase: "privilege-escalation", Technique: "T1611",
			Remediation: "Add a non-root USER before the final entrypoint so the default payload runs with the least host reach.",
		})
	}
}

func dockerFromImage(line string) string {
	fields := strings.Fields(line)
	for _, field := range fields[1:] {
		if strings.HasPrefix(field, "--") {
			continue
		}
		if strings.EqualFold(field, "AS") {
			return ""
		}
		return field
	}
	return ""
}

// dockerImagePinned reports whether an image reference is immutable enough to
// build from: scratch, a digest, or a tag other than latest. Registry ports
// such as registry.local:5000/team/app do not count as a tag.
func dockerImagePinned(image string) bool {
	img := strings.ToLower(strings.TrimSpace(image))
	if img == "" || img == "scratch" {
		return true
	}
	if strings.Contains(img, "$") {
		return false
	}
	if strings.Contains(img, "@sha256:") {
		return true
	}
	name := img
	if idx := strings.Index(name, "@"); idx >= 0 {
		name = name[:idx]
	}
	last := name
	if idx := strings.LastIndex(last, "/"); idx >= 0 {
		last = last[idx+1:]
	}
	if !strings.Contains(last, ":") {
		return false
	}
	tag := last[strings.LastIndex(last, ":")+1:]
	return tag != "" && tag != "latest"
}

func dockerLineHasSecret(line string) bool {
	space := strings.IndexAny(line, " \t")
	if space < 0 {
		return false
	}
	rest := strings.TrimSpace(line[space+1:])
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return false
	}
	// Legacy form: ENV KEY value with spaces instead of KEY=value.
	if !strings.Contains(fields[0], "=") {
		value := strings.TrimSpace(strings.TrimPrefix(rest, fields[0]))
		return isSecretEnvKey(fields[0]) && isLiteralEnvValue(value)
	}
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if ok && isSecretEnvKey(key) && isLiteralEnvValue(value) {
			return true
		}
	}
	return false
}

func isSecretEnvKey(key string) bool {
	k := strings.ToLower(strings.Trim(strings.TrimSpace(key), `"'`))
	if k == "" || !reSecretEnvKey.MatchString(k) {
		return false
	}
	for _, suffix := range []string{"_file", "_path", "_dir", "_name", "_ref", "_type", "file", "path", "name", "ref", "type"} {
		if strings.HasSuffix(k, suffix) {
			return false
		}
	}
	return true
}

func isLiteralEnvValue(value string) bool {
	v := strings.Trim(strings.TrimSpace(value), `"'`)
	if v == "" {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "~", "yes", "no", "on", "off":
		return false
	}
	if strings.HasPrefix(v, "$") || strings.Contains(v, "${") || strings.Contains(v, "{{") {
		return false
	}
	return !isPlaceholder(v)
}

func auditContainerManifest(raw string, report *Report) {
	hostPathIndent := -1
	capsIndent := -1
	pendingSecretName := false
	for idx, rawLine := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		lineNum := idx + 1
		rawTrim := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(rawTrim)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		report.Reviewed++
		lower := strings.ToLower(trimmed)
		indent := len(rawTrim) - len(strings.TrimLeft(rawTrim, " \t"))

		rootMount := false
		if hostPathIndent >= 0 {
			if indent <= hostPathIndent {
				hostPathIndent = -1
			} else if reManifestHostPathRoot.MatchString(lower) {
				rootMount = true
			}
		}
		if reManifestHostPathKey.MatchString(lower) {
			hostPathIndent = indent
		} else if reManifestHostPathInline.MatchString(lower) {
			rootMount = true
		}
		if reManifestSourceRoot.MatchString(lower) || strings.Contains(lower, "/:/") {
			rootMount = true
		}
		if rootMount {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-root-mount", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Mounting the host root exposes every file and device; prove read/write reach in a snapshot-backed lab node only.",
			})
		}

		if reManifestPrivileged.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-privileged-container", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Privileged mode removes seccomp and device isolation; enumerate reachable host devices and mounts in an isolated lab node.",
			})
		}
		if reManifestHostNetwork.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-network", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Host networking lands the payload in the node's namespace; use it to reach services the pod network hides, lab only.",
			})
		}
		if reManifestHostPID.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-pid", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Host PID sharing exposes node processes; map credential-bearing processes from inside the lab container.",
			})
		}
		if reManifestHostIPC.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-ipc", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Host IPC exposes node shared memory and semaphores; use it only to demonstrate cross-container reach in the lab.",
			})
		}
		if reManifestUserNS.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-host-userns", Line: lineNum, Severity: "medium",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "Sharing the host user namespace maps container root to host root; keep the default private user namespace for payloads.",
			})
		}
		if reManifestPrivEsc.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-privilege-escalation-allowed", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "allowPrivilegeEscalation keeps setuid and file capabilities usable; drop it so a compromised process cannot gain more privilege.",
			})
		}
		if reManifestRunAsRoot.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-root-user-config", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "The container is configured to run as root; set a non-root numeric user and runAsNonRoot so host reach is minimized.",
			})
		}
		if reManifestWritableRoot.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-writable-rootfs", Line: lineNum, Severity: "medium",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "A writable root filesystem lets a foothold persist and stage tooling; set readOnlyRootFilesystem and mount only scratch volumes.",
			})
		}
		if reManifestProcUnmasked.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-proc-unmasked", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "procMount: Unmasked exposes host /proc entries; keep the default masked proc mount for payload containers.",
			})
		}
		if reManifestUnconfined.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-unconfined-profile", Line: lineNum, Severity: "medium",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "An unconfined seccomp or AppArmor profile removes syscall filtering; use the runtime default so escape primitives are constrained.",
			})
		}
		if reManifestDockerSocket.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-docker-socket", Line: lineNum, Severity: "critical",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "A mounted runtime socket is root-equivalent host control; demonstrate a benign container-spawn proof in the lab.",
			})
		}
		if reManifestAutoToken.MatchString(lower) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-automount-token", Line: lineNum, Severity: "high",
				Phase: "credential-access", Technique: "T1528",
				Remediation: "Auto-mounted workload tokens are readable from inside the pod; record token scope, never the token.",
			})
		}
		if manifestDangerousCapabilities(lower, &capsIndent, indent) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-dangerous-capabilities", Line: lineNum, Severity: "high",
				Phase: "privilege-escalation", Technique: "T1611",
				Remediation: "SYS_ADMIN and NET_ADMIN open mount and packet paths; list each capability's concrete escape use before testing.",
			})
		}
		if manifestPlaintextSecret(trimmed, &pendingSecretName) {
			report.Findings = append(report.Findings, Finding{
				Rule: "surface-plaintext-secret", Line: lineNum, Severity: "critical",
				Phase: "credential-access", Technique: "T1552.001",
				Remediation: "A secret is stored in plaintext in the manifest; treat it as burned, rotate it, and inject it at runtime from a secret store.",
			})
		}
	}
}

func manifestDangerousCapabilities(lower string, capsIndent *int, indent int) bool {
	dangerous := false
	if *capsIndent >= 0 {
		if indent <= *capsIndent {
			*capsIndent = -1
		} else if strings.HasPrefix(lower, "add:") && strings.Contains(lower, "all") {
			dangerous = true
		}
	}
	if strings.Contains(lower, "capabilities:") {
		if strings.Contains(lower, "{") {
			if strings.Contains(lower, "all") {
				dangerous = true
			}
		} else {
			*capsIndent = indent
		}
	}
	for _, capability := range []string{"sys_admin", "sys_ptrace", "sys_module", "net_admin", "dac_read_search", "dac_override"} {
		if strings.Contains(lower, capability) {
			dangerous = true
		}
	}
	if strings.Contains(lower, "cap_add") && strings.Contains(lower, "all") {
		dangerous = true
	}
	if strings.HasPrefix(lower, "-") && strings.TrimSpace(strings.TrimPrefix(lower, "-")) == "all" {
		dangerous = true
	}
	return dangerous
}

func manifestPlaintextSecret(trimmed string, pendingSecretName *bool) bool {
	lower := strings.ToLower(trimmed)
	entry := lower
	hadDash := strings.HasPrefix(entry, "-")
	if hadDash {
		entry = strings.TrimSpace(strings.TrimPrefix(entry, "-"))
	}
	// Kubernetes env entries: "- name: DB_PASSWORD" followed by "value: ...".
	if hadDash && strings.HasPrefix(entry, "name:") {
		name := strings.Trim(strings.TrimSpace(strings.TrimPrefix(entry, "name:")), `"'`)
		*pendingSecretName = isSecretEnvKey(name)
		return false
	}
	if *pendingSecretName {
		if strings.HasPrefix(entry, "value:") {
			value := strings.TrimSpace(strings.TrimPrefix(entry, "value:"))
			*pendingSecretName = false
			return isLiteralEnvValue(value)
		}
		if strings.HasPrefix(entry, "valuefrom") || strings.Contains(entry, ":") {
			*pendingSecretName = false
		}
	}
	line := trimmed
	if strings.HasPrefix(line, "-") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
	}
	if key, value, ok := strings.Cut(line, "="); ok {
		if isSecretEnvKey(key) && isLiteralEnvValue(value) {
			return true
		}
	}
	if key, value, ok := strings.Cut(line, ":"); ok {
		if isSecretEnvKey(key) && isLiteralEnvValue(value) {
			return true
		}
	}
	return false
}
