// Package sandbox implements a fail-closed, disposable container sandbox for
// lab-only command execution. It never pulls an image, never enables a network,
// drops every capability, runs as a non-root user, and copies the workspace
// into a temporary directory that is removed after the run.
package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mevarx/Skinner/internal/ignore"
)

const (
	BackendAuto   = "auto"
	BackendDocker = "docker"
	BackendPodman = "podman"

	DefaultMemory         = "512m"
	DefaultCPUs           = "1"
	DefaultPIDs           = 128
	DefaultTimeout        = 60 * time.Second
	DefaultMaxOutputBytes = 256 << 10
	DefaultMaxFiles       = 5000
	DefaultMaxBytes       = 64 << 20
	MaxFileBytes          = 16 << 20
)

// Spec is one sandbox request. Zero values select the safe default. The
// workspace is the only host directory that is copied in; a caller cannot add
// mounts, capabilities, environment variables, or a network.
type Spec struct {
	Backend        string
	Image          string
	Workspace      string
	Command        []string
	Memory         string
	CPUs           string
	PIDs           int
	Timeout        time.Duration
	MaxOutputBytes int

	// SensitiveMatcher is an optional workspace policy supplied by the caller.
	// It is never parsed from model input; ignored and sensitive paths are
	// omitted from the disposable copy so the sandbox cannot bypass the file
	// tools' workspace rules.
	SensitiveMatcher *ignore.SensitiveMatcher
}

// Plan is the exact invocation a run would use. It is safe to print: it names
// the workspace path and command but never an environment variable or secret.
type Plan struct {
	Backend       string   `json:"backend"`
	Image         string   `json:"image"`
	Workspace     string   `json:"workspace"`
	ContainerName string   `json:"container_name"`
	Command       []string `json:"command"`
	Args          []string `json:"args"`
	CommandLine   string   `json:"command_line"`
	Security      []string `json:"security"`
	Notes         []string `json:"notes,omitempty"`
}

var imageRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
var memoryPattern = regexp.MustCompile(`(?i)^([1-9][0-9]{0,4})([bkmg])$`)

// Normalize validates a spec and fills defaults. It never resolves a backend or
// touches the filesystem beyond checking that the workspace is a directory.
func Normalize(spec Spec) (Spec, error) {
	spec.Backend = strings.ToLower(strings.TrimSpace(spec.Backend))
	switch spec.Backend {
	case "":
		spec.Backend = BackendAuto
	case BackendAuto, BackendDocker, BackendPodman:
	default:
		return Spec{}, fmt.Errorf("sandbox backend must be auto, docker, or podman, got %q", spec.Backend)
	}
	spec.Image = strings.TrimSpace(spec.Image)
	if spec.Image == "" {
		return Spec{}, errors.New("sandbox needs an image that is already present locally; set sandbox.image or pass image")
	}
	if !imageRefPattern.MatchString(spec.Image) {
		return Spec{}, errors.New("sandbox image reference contains unsupported characters; use a plain image[:tag] or image@digest")
	}
	if strings.TrimSpace(spec.Workspace) == "" {
		spec.Workspace = "."
	}
	workspace, err := filepath.Abs(spec.Workspace)
	if err != nil {
		return Spec{}, fmt.Errorf("resolve sandbox workspace: %w", err)
	}
	info, err := os.Stat(workspace)
	if err != nil || !info.IsDir() {
		return Spec{}, errors.New("sandbox workspace is not a readable directory")
	}
	spec.Workspace = workspace
	if len(spec.Command) == 0 {
		return Spec{}, errors.New("sandbox needs a command; pass it after --")
	}
	if len(spec.Command) > 64 {
		return Spec{}, errors.New("sandbox command has more than 64 arguments")
	}
	total := 0
	for _, arg := range spec.Command {
		if strings.ContainsRune(arg, 0) {
			return Spec{}, errors.New("sandbox command argument contains a NUL byte")
		}
		total += len(arg)
	}
	if total > 16<<10 {
		return Spec{}, errors.New("sandbox command arguments exceed 16 KiB")
	}
	if strings.TrimSpace(spec.Memory) == "" {
		spec.Memory = DefaultMemory
	}
	spec.Memory = strings.ToLower(strings.TrimSpace(spec.Memory))
	match := memoryPattern.FindStringSubmatch(spec.Memory)
	if match == nil {
		return Spec{}, errors.New("sandbox memory must look like 256m or 1g")
	}
	base, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil {
		return Spec{}, errors.New("sandbox memory is invalid")
	}
	multiplier := int64(1)
	switch match[2] {
	case "b":
	case "k":
		multiplier = 1 << 10
	case "m":
		multiplier = 1 << 20
	case "g":
		multiplier = 1 << 30
	}
	memoryBytes := base * multiplier
	if memoryBytes < 16<<20 || memoryBytes > 8<<30 {
		return Spec{}, errors.New("sandbox memory must be between 16m and 8g")
	}
	if strings.TrimSpace(spec.CPUs) == "" {
		spec.CPUs = DefaultCPUs
	}
	cpus, err := strconv.ParseFloat(strings.TrimSpace(spec.CPUs), 64)
	if err != nil || math.IsNaN(cpus) || math.IsInf(cpus, 0) || cpus < 0.1 || cpus > 8 {
		return Spec{}, errors.New("sandbox cpus must be between 0.1 and 8")
	}
	spec.CPUs = strconv.FormatFloat(cpus, 'f', -1, 64)
	if spec.PIDs == 0 {
		spec.PIDs = DefaultPIDs
	}
	if spec.PIDs < 16 || spec.PIDs > 4096 {
		return Spec{}, errors.New("sandbox pids must be between 16 and 4096")
	}
	if spec.Timeout == 0 {
		spec.Timeout = DefaultTimeout
	}
	if spec.Timeout < time.Second || spec.Timeout > 10*time.Minute {
		return Spec{}, errors.New("sandbox timeout must be between 1s and 10m")
	}
	if spec.MaxOutputBytes == 0 {
		spec.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if spec.MaxOutputBytes < 4096 || spec.MaxOutputBytes > 1<<20 {
		return Spec{}, errors.New("sandbox output limit must be between 4 KiB and 1 MiB")
	}
	return spec, nil
}

// BuildPlan builds the exact invocation without contacting a container backend.
// The command is not run and the workspace is not copied.
func BuildPlan(spec Spec) (Plan, error) {
	normalized, err := Normalize(spec)
	if err != nil {
		return Plan{}, err
	}
	name, err := containerName()
	if err != nil {
		return Plan{}, err
	}
	backend := normalized.Backend
	if backend == BackendAuto {
		backend = BackendDocker
	}
	args := runArgs(normalized, name, normalized.Workspace)
	return Plan{
		Backend:       backend,
		Image:         normalized.Image,
		Workspace:     normalized.Workspace,
		ContainerName: name,
		Command:       append([]string(nil), normalized.Command...),
		Args:          args,
		CommandLine:   quoteCommand(backend, args),
		Security:      securityNotes(),
		Notes: []string{
			"plan only: no image pull, no container start, and no workspace copy has happened",
			"auto selects Docker for the plan; a run resolves Docker or Podman on this host",
		},
	}, nil
}

func runArgs(spec Spec, name, hostWorkspace string) []string {
	args := []string{
		"run", "--rm",
		"--name", name,
		"--label", "skinner.sandbox=1",
		"--pull", "never",
		"--network", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(spec.PIDs),
		"--memory", spec.Memory,
		"--memory-swap", spec.Memory,
		"--cpus", spec.CPUs,
		"--read-only",
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
		"--user", "65532:65532",
		"--workdir", "/workspace",
		"--env", "HOME=/tmp",
		"--env", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--volume", hostWorkspace + ":/workspace:rw",
		"--log-driver", "none",
		spec.Image,
	}
	return append(args, spec.Command...)
}

func securityNotes() []string {
	return []string{
		"no network (--network none)",
		"all Linux capabilities dropped (--cap-drop ALL)",
		"privilege escalation blocked (no-new-privileges)",
		"read-only root filesystem with a bounded /tmp tmpfs",
		"non-root user 65532:65532",
		"memory, CPU, and PID limits enforced",
		"images are never pulled (--pull=never)",
		"only a disposable workspace copy is mounted",
	}
}

func containerName() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate sandbox container name: %w", err)
	}
	return "skinner-sandbox-" + hex.EncodeToString(buf), nil
}

func quoteCommand(binary string, args []string) string {
	parts := append([]string{binary}, args...)
	for i, part := range parts {
		if part == "" {
			parts[i] = "''"
			continue
		}
		if strings.ContainsAny(part, " \t\n'\"\\$`;&|<>()*?[]{}!#~") {
			parts[i] = "'" + strings.ReplaceAll(part, "'", `'\''`) + "'"
		}
	}
	return strings.Join(parts, " ")
}
