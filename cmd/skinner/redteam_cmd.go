package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mevarx/Skinner/internal/agent"
	"github.com/mevarx/Skinner/internal/redteam"
	"github.com/spf13/cobra"
)

func newRedTeamCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "redteam",
		Short: "Run offline offensive-security analysis and list red-team agents",
		Long:  "Offline red-team analysis and agents for the Skinner harness. Analyzer subcommands read bounded evidence from stdin and never touch the network; the same analyzers are registered as native tools and exposed over MCP. Run the harness as a red-team agent with `skinner --persona <name>`.",
	}
	cmd.AddCommand(
		newRedTeamReconCommand(),
		newRedTeamSurfaceCommand(),
		newRedTeamSigmaCommand(),
		newRedTeamYARACommand(),
		newRedTeamOpsecCommand(),
		newRedTeamPlanCommand(),
		newRedTeamPhishCommand(),
		newRedTeamCredsCommand(),
		newRedTeamDetectCommand(),
		newRedTeamKitCommand(),
		newRedTeamArsenalCommand(),
		newRedTeamAgentsCommand(),
		newRedTeamDelegationCommand(),
		newRedTeamAgentCommand(),
		newRedTeamMCPCommand(),
	)
	return cmd
}

func newRedTeamReconCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "recon",
		Short: "Extract attack surface and exposures from captured evidence offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.Recon(cmd.InOrStdin()))
		},
	}
}

func newRedTeamSurfaceCommand() *cobra.Command {
	var kind string
	cmd := &cobra.Command{
		Use:   "surface",
		Short: "Audit a Dockerfile, Compose, or Kubernetes manifest for attack paths offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditSurface(cmd.InOrStdin(), kind))
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "auto", "Target manifest kind: auto, dockerfile, compose, or k8s")
	return cmd
}

func newRedTeamSigmaCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "sigma",
		Short: "Audit a Sigma detection rule for blind spots and ATT&CK coverage offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.LintSigma(cmd.InOrStdin()))
		},
	}
}

func newRedTeamYARACommand() *cobra.Command {
	return &cobra.Command{
		Use:   "yara",
		Short: "Audit a YARA rule for structure, noise, and ATT&CK coverage offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.LintYARA(cmd.InOrStdin()))
		},
	}
}

func newRedTeamOpsecCommand() *cobra.Command {
	var sameLimit, totalLimit int
	cmd := &cobra.Command{
		Use:   "opsec",
		Short: "Review Skinner headless JSONL for operational-security footprint",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.ReviewOpsec(cmd.InOrStdin(), sameLimit, totalLimit))
		},
	}
	cmd.Flags().IntVar(&sameLimit, "same-tool-limit", redteam.DefaultSameToolLimit, "Flag a consecutive run of this many calls to one tool")
	cmd.Flags().IntVar(&totalLimit, "total-tool-limit", redteam.DefaultTotalToolLimit, "Flag this many total tool calls in the supplied stream")
	return cmd
}

func newRedTeamPlanCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "plan",
		Short: "Order ATT&CK techniques from evidence or a prior report into an offline plan",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.Plan(cmd.InOrStdin()))
		},
	}
}

func newRedTeamPhishCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "phish",
		Short: "Triage captured phishing artifacts for relay, credential, and session-capture evidence offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditPhish(cmd.InOrStdin()))
		},
	}
}

func newRedTeamCredsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "creds",
		Short: "Triage captured evidence for exposed credential classes offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditCreds(cmd.InOrStdin()))
		},
	}
}

func newRedTeamDetectCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "detect",
		Short: "Hunt captured host, network, or authentication telemetry for offensive observables offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			in := cmd.InOrStdin()
			if strings.TrimSpace(path) != "" {
				file, err := os.Open(path)
				if err != nil {
					return err
				}
				defer file.Close()
				in = file
			}
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditDetect(in))
		},
	}
	cmd.Flags().StringVar(&path, "path", "", "Read evidence from a file instead of stdin")
	return cmd
}

func newRedTeamKitCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "kit",
		Short: "Profile a suspect source tree offline without building or running it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditKit(path))
		},
	}
	cmd.Flags().StringVar(&path, "path", ".", "Directory to profile")
	return cmd
}

func newRedTeamArsenalCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "arsenal",
		Short: "Inventory a local offensive-tool collection offline without executing it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditArsenal(path))
		},
	}
	cmd.Flags().StringVar(&path, "path", ".", "Directory to inventory")
	return cmd
}

func newRedTeamAgentsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "agents",
		Short: "Print the offline red-team agent roster with ready-to-paste prompts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(redteam.Agents()); err != nil {
				return errors.New("could not write red-team agent roster")
			}
			return nil
		},
	}
}

func newRedTeamDelegationCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delegation",
		Short: "Show how a delegated role resolves to a persona and its tools",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "A delegated role resolves through the harness's WorkerPersonas map.")
			fmt.Fprintln(out, "The role name is the entire contract: it selects the system prompt and the bound tools.")
			fmt.Fprintln(out)
			fmt.Fprintf(out, "%-10s %-22s %-46s %s\n", "ROLE", "PHASE", "TOOLS", "HANDS OFF")
			for _, agent := range redteam.Agents() {
				fmt.Fprintf(out, "%-10s %-22s %-46s %s\n", agent.Name, agent.Phase, strings.Join(agent.Tools, ", "), agent.Handoff)
			}
			fmt.Fprintln(out)
			fmt.Fprintln(out, "delegate_parallel payload — the role names are the only wiring:")
			fmt.Fprintln(out, `{"tasks":[`)
			fmt.Fprintln(out, `  {"role":"arsenal","task":"Inventory .tmp/Offensive-Security-Tools and name the observables.","mode":"read_only"},`)
			fmt.Fprintln(out, `  {"role":"creds","task":"Triage evidence/proxy.log for exposed credential classes.","mode":"read_only"}`)
			fmt.Fprintln(out, `]}`)
			return nil
		},
	}
}

func newRedTeamAgentCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "agent <name>",
		Short: "Show one red-team agent's persona, kickoff task, and how to run it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			selected, ok := redteam.Lookup(args[0])
			if !ok {
				return fmt.Errorf("unknown red-team agent %q: choose one of %s", args[0], redteam.AgentNames())
			}
			info := struct {
				redteam.Agent
				Run string `json:"run"`
			}{Agent: selected, Run: "skinner --persona " + selected.Name}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(info); err != nil {
				return errors.New("could not write red-team agent")
			}
			return nil
		},
	}
}

// applyRedTeamPersona installs the selected red-team persona on the loop and
// always wires the role map so delegated subagents named after a roster role
// inherit that role's system prompt.
func applyRedTeamPersona(loop *agent.AgentLoop, name string) error {
	loop.WorkerPersonas = redteam.PersonaMap()
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	selected, ok := redteam.Lookup(name)
	if !ok {
		return fmt.Errorf("unknown red-team agent %q: choose one of %s", name, redteam.AgentNames())
	}
	loop.Persona = selected.System
	return nil
}

func newRedTeamMCPCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Run a read-only stdio MCP server exposing Skinner's red-team analyzers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return redteam.ServeMCP(cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
}

func writeRedTeamReport(out io.Writer, report redteam.Report) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return errors.New("could not write red-team report")
	}
	if report.Verdict == "incomplete" {
		return errors.New("red-team analysis incomplete; see JSON report")
	}
	return nil
}
