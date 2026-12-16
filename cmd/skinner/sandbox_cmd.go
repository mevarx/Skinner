package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mevarx/Skinner/internal/ignore"
	"github.com/mevarx/Skinner/internal/sandbox"
	"github.com/spf13/cobra"
)

type sandboxOptions struct {
	backend        string
	image          string
	workspace      string
	memory         string
	cpus           string
	pids           int
	timeoutSeconds int
}

func newSandboxCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Run lab commands in a disposable, offline container sandbox",
		Long:  "A fail-closed container sandbox for lab-only proof work. The sandbox never pulls an image, never enables a network, drops all capabilities, runs as a non-root user with a read-only root filesystem, and copies the workspace into a temporary directory that is deleted afterwards. `plan` prints the exact invocation without executing it; `run` requires --approve.",
	}
	cmd.AddCommand(newSandboxCheckCommand(), newSandboxPlanCommand(), newSandboxRunCommand())
	return cmd
}

func (o *sandboxOptions) bind(cmd *cobra.Command, imageRequired bool) {
	cmd.Flags().StringVar(&o.backend, "backend", sandbox.BackendAuto, "Container backend: auto, docker, or podman")
	cmd.Flags().StringVar(&o.image, "image", "", "Container image already present locally (required; never pulled)")
	cmd.Flags().StringVar(&o.workspace, "workspace", ".", "Workspace directory to copy into the sandbox")
	cmd.Flags().StringVar(&o.memory, "memory", sandbox.DefaultMemory, "Memory limit such as 256m or 1g")
	cmd.Flags().StringVar(&o.cpus, "cpus", sandbox.DefaultCPUs, "CPU limit between 0.1 and 8")
	cmd.Flags().IntVar(&o.pids, "pids", sandbox.DefaultPIDs, "PID limit between 16 and 4096")
	cmd.Flags().IntVar(&o.timeoutSeconds, "timeout", int(sandbox.DefaultTimeout/time.Second), "Wall-clock limit in seconds")
	if imageRequired {
		_ = cmd.MarkFlagRequired("image")
	}
}

func (o *sandboxOptions) spec(command []string) sandbox.Spec {
	workspace := o.workspace
	if strings.TrimSpace(workspace) == "" {
		workspace = "."
	}
	matcher := ignore.NewSensitiveMatcher(ignore.LoadMatcher(workspace), nil)
	return sandbox.Spec{
		Backend: o.backend, Image: o.image, Workspace: workspace, Command: command,
		Memory: o.memory, CPUs: o.cpus, PIDs: o.pids,
		Timeout:          time.Duration(o.timeoutSeconds) * time.Second,
		SensitiveMatcher: matcher,
	}
}

func newSandboxCheckCommand() *cobra.Command {
	var backend, image string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check for a local Docker or Podman backend and an already-present image",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			report := sandbox.NewEngine().Check(cmd.Context(), backend, image)
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return errors.New("could not write sandbox check report")
			}
			if report.Verdict != "ready" {
				return errors.New("sandbox is unavailable; see JSON report")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&backend, "backend", sandbox.BackendAuto, "Container backend: auto, docker, or podman")
	cmd.Flags().StringVar(&image, "image", "", "Optional image to verify without pulling")
	return cmd
}

func newSandboxPlanCommand() *cobra.Command {
	var opts sandboxOptions
	cmd := &cobra.Command{
		Use:   "plan --image <image> [flags] -- <command> [args...]",
		Short: "Print the exact sandbox invocation without executing it",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			plan, err := sandbox.BuildPlan(opts.spec(args))
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(plan); err != nil {
				return errors.New("could not write sandbox plan")
			}
			return nil
		},
	}
	opts.bind(cmd, true)
	return cmd
}

func newSandboxRunCommand() *cobra.Command {
	var opts sandboxOptions
	var approve bool
	cmd := &cobra.Command{
		Use:   "run --image <image> --approve [flags] -- <command> [args...]",
		Short: "Execute one command in a disposable, offline container sandbox",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if !approve {
				return errors.New("sandbox run executes code: rerun with --approve after reviewing `skinner sandbox plan`")
			}
			result, err := sandbox.NewEngine().Run(cmd.Context(), opts.spec(args), cmd.OutOrStdout(), cmd.ErrOrStderr())
			if result.Backend != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "sandbox: backend=%s image=%s exit=%d files=%d bytes=%d\n",
					result.Backend, result.Image, result.ExitCode, result.FilesCopied, result.BytesCopied)
			}
			if err != nil {
				return err
			}
			if result.ExitCode != 0 {
				return fmt.Errorf("sandbox command exited with code %d", result.ExitCode)
			}
			return nil
		},
	}
	opts.bind(cmd, true)
	cmd.Flags().BoolVar(&approve, "approve", false, "Approve this execution; without it the command is refused")
	return cmd
}
