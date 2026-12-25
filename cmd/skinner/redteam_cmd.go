package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mevarx/Skinner/internal/agent"
	"github.com/mevarx/Skinner/internal/config"
	"github.com/mevarx/Skinner/internal/redteam"
	"github.com/mevarx/Skinner/internal/safetext"
	"github.com/spf13/cobra"
)

func newRedTeamCommand() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "redteam",
		Short: "Run offline offensive-security analysis and list red-team agents",
		Long:  "Offline red-team analysis and agents for the Skinner harness. Analyzer subcommands read bounded evidence from stdin or the workspace and never touch the network; the same analyzers are registered as native tools and exposed over MCP. Run the harness as a red-team agent with `skinner --persona <name>`.",
	}
	cmd.PersistentFlags().StringVar(&format, "format", "json", "Output format for report and codescan commands: json, md, or sarif")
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
		newRedTeamGateCommand(),
		newRedTeamWorkflowCommand(),
		newRedTeamOpplanCommand(),
		newRedTeamCodeScanCommand(),
		newRedTeamArtifactsCommand(),
		newRedTeamPipelineCommand(),
		newRedTeamLedgerCommand(),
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.Recon(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditSurface(cmd.InOrStdin(), kind), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.LintSigma(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.LintYARA(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.ReviewOpsec(cmd.InOrStdin(), sameLimit, totalLimit), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.Plan(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditPhish(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditCreds(cmd.InOrStdin()), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditDetect(in), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditKit(path), redTeamFormat(cmd))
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
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditArsenal(path), redTeamFormat(cmd))
		},
	}
	cmd.Flags().StringVar(&path, "path", ".", "Directory to inventory")
	return cmd
}

func newRedTeamGateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "gate",
		Short: "Review a finding record against the seven-question evidence gate offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeRedTeamReport(cmd.OutOrStdout(), redteam.AuditGate(cmd.InOrStdin()), redTeamFormat(cmd))
		},
	}
}

func newRedTeamWorkflowCommand() *cobra.Command {
	var kind string
	cmd := &cobra.Command{
		Use:   "workflow",
		Short: "Emit a staged red-team/bug-bounty/pentest workflow plan offline (planning metadata only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			plan := redteam.AuditWorkflowKind(cmd.InOrStdin(), kind)
			if err := enc.Encode(plan); err != nil {
				return errors.New("could not write red-team workflow plan")
			}
			if plan.Verdict == "incomplete" {
				return errors.New("red-team workflow planning incomplete; see JSON report")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "auto", "Engagement kind: auto, red-team, bug-bounty, or pentest")
	return cmd
}

func newRedTeamOpplanCommand() *cobra.Command {
	var template bool
	cmd := &cobra.Command{
		Use:   "opplan",
		Short: "Validate an OPPLAN document and compute the ready objective frontier offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			if template {
				_, err := io.WriteString(cmd.OutOrStdout(), redteam.OpplanTemplate()+"\n")
				if err != nil {
					return errors.New("could not write OPPLAN template")
				}
				return nil
			}
			report := redteam.AuditOpplan(cmd.InOrStdin())
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return errors.New("could not write OPPLAN report")
			}
			if report.Verdict == "incomplete" {
				return errors.New("OPPLAN validation incomplete; see JSON report")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&template, "template", false, "Print a parseable starter OPPLAN instead of reading stdin")
	return cmd
}

func newRedTeamCodeScanCommand() *cobra.Command {
	var path, extensions string
	var maxFiles, maxHits int
	cmd := &cobra.Command{
		Use:   "codescan",
		Short: "Rank a source tree offline by source-to-sink shape without snippets or execution",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			report := redteam.ScanSourceTree(path, redteam.CodeScanOptions{
				Extensions: extensions, MaxFiles: maxFiles, MaxHits: maxHits,
			})
			return writeRedTeamCodeScan(cmd.OutOrStdout(), report, redTeamFormat(cmd))
		},
	}
	cmd.Flags().StringVar(&path, "path", ".", "Source directory to rank")
	cmd.Flags().StringVar(&extensions, "extensions", "", "Comma-separated extensions to scan (default: common web and systems languages)")
	cmd.Flags().IntVar(&maxFiles, "max-files", 0, "Maximum files to scan (default 2000, max 10000)")
	cmd.Flags().IntVar(&maxHits, "max-hits", 0, "Maximum hits to return (default 200, max 1000)")
	return cmd
}

func newRedTeamArtifactsCommand() *cobra.Command {
	var root, manifestPath string
	cmd := &cobra.Command{
		Use:   "artifacts",
		Short: "Verify an engagement artifact manifest and its workspace file hashes offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			in := cmd.InOrStdin()
			if strings.TrimSpace(manifestPath) != "" {
				file, err := os.Open(manifestPath)
				if err != nil {
					return err
				}
				defer file.Close()
				in = file
			}
			report := redteam.VerifyArtifacts(in, root)
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return errors.New("could not write artifact report")
			}
			if report.Verdict == "incomplete" {
				return errors.New("artifact verification incomplete; see JSON report")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&root, "root", ".", "Directory containing the artifact files")
	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Read the manifest from a file instead of stdin")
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
			fmt.Fprintln(out, "A delegated role resolves through the harness's WorkerPersonas, WorkerRoleTools, and result schemas.")
			fmt.Fprintln(out, "The role name selects the system prompt, bound red-team analyzers, and validated JSON result contract (scribe returns Markdown).")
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
	loop.WorkerRoleTools = redteam.RoleToolMap()
	loop.WorkerRoleOrder = redteam.Chain()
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

func newRedTeamPipelineCommand() *cobra.Command {
	var path string
	var maxParallel int
	cmd := &cobra.Command{
		Use:   "pipeline",
		Short: "Build a deterministic OPPLAN -> specialist -> verifier -> scribe handoff plan offline",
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
			plan := redteam.BuildPipeline(in, redteam.PipelineOptions{MaxParallel: maxParallel})
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(plan); err != nil {
				return errors.New("could not write red-team pipeline plan")
			}
			if plan.Verdict == "incomplete" {
				return errors.New("red-team pipeline planning incomplete; see JSON report")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&path, "path", "", "Read OPPLAN JSON from a file instead of stdin")
	cmd.Flags().IntVar(&maxParallel, "max-parallel", 4, "Maximum parallel specialist tasks to emit (1-16)")
	return cmd
}

func openRedTeamLedgerCLI() (*redteam.Ledger, error) {
	if err := config.EnsureDirs(); err != nil {
		return nil, err
	}
	return redteam.NewLedger(config.RedTeamLedgerDBPath())
}

func newRedTeamLedgerCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ledger",
		Short: "Manage the persistent SQLite red-team finding and evidence ledger",
	}
	cmd.AddCommand(
		newRedTeamLedgerListCommand(),
		newRedTeamLedgerIngestCommand(),
		newRedTeamLedgerVerifyCommand(),
		newRedTeamLedgerExportCommand(),
	)
	return cmd
}

func newRedTeamLedgerListCommand() *cobra.Command {
	var engagement, status, severity, technique, phase, sourceTool string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "Query persisted red-team findings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			ledger, err := openRedTeamLedgerCLI()
			if err != nil {
				return err
			}
			defer ledger.Close()
			findings, err := ledger.Query(redteam.LedgerQuery{
				Workspace:  cliWorkspaceRoot(),
				Engagement: engagement,
				Status:     status,
				Severity:   severity,
				Technique:  technique,
				Phase:      phase,
				SourceTool: sourceTool,
				Limit:      limit,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(findings) == 0 {
				fmt.Fprintln(out, "No ledger findings found.")
				return nil
			}
			for _, f := range findings {
				fmt.Fprintf(out, "%s [%s|%s|gate=%d/7] %s %s (%s)\n",
					safetext.Sanitize(f.ID),
					safetext.Sanitize(f.Severity),
					safetext.Sanitize(f.Status),
					f.GateScore,
					safetext.Sanitize(f.Rule),
					safetext.Sanitize(f.Location),
					safetext.Sanitize(f.SourceTool),
				)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&engagement, "engagement", "", "Filter by engagement name")
	cmd.Flags().StringVar(&status, "status", "", "Filter by status: candidate, verified, false_positive, unverified, mitigated")
	cmd.Flags().StringVar(&severity, "severity", "", "Filter by severity")
	cmd.Flags().StringVar(&technique, "technique", "", "Filter by ATT&CK technique ID")
	cmd.Flags().StringVar(&phase, "phase", "", "Filter by kill-chain phase")
	cmd.Flags().StringVar(&sourceTool, "source", "", "Filter by source analyzer")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum findings to return")
	return cmd
}

func newRedTeamLedgerIngestCommand() *cobra.Command {
	var kind, engagement, sha, path string
	cmd := &cobra.Command{
		Use:   "ingest",
		Short: "Ingest a redteam JSON report or codescan report into the persistent ledger",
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
			data, err := io.ReadAll(io.LimitReader(in, redteam.MaxEvidenceBytes*4))
			if err != nil {
				return err
			}
			ledger, err := openRedTeamLedgerCLI()
			if err != nil {
				return err
			}
			defer ledger.Close()
			var summary redteam.IngestSummary
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "", "report":
				var report redteam.Report
				if err := json.Unmarshal(data, &report); err != nil {
					return fmt.Errorf("invalid redteam report JSON: %w", err)
				}
				summary, err = ledger.IngestReport(cliWorkspaceRoot(), engagement, report, sha)
			case "codescan":
				var report redteam.CodeScanReport
				if err := json.Unmarshal(data, &report); err != nil {
					return fmt.Errorf("invalid codescan report JSON: %w", err)
				}
				summary, err = ledger.IngestCodeScan(cliWorkspaceRoot(), engagement, report)
			default:
				return fmt.Errorf("unknown kind %q (expected report or codescan)", kind)
			}
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(summary)
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "report", "Input JSON kind: report or codescan")
	cmd.Flags().StringVar(&engagement, "engagement", "", "Engagement label")
	cmd.Flags().StringVar(&sha, "evidence-sha256", "", "Optional evidence SHA-256 digest")
	cmd.Flags().StringVar(&path, "path", "", "Read JSON from a file instead of stdin")
	return cmd
}

func newRedTeamLedgerVerifyCommand() *cobra.Command {
	var status, notes, gatePath string
	cmd := &cobra.Command{
		Use:   "verify <finding-id>",
		Short: "Update a ledger finding's verification status and optional gate report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			ledger, err := openRedTeamLedgerCLI()
			if err != nil {
				return err
			}
			defer ledger.Close()
			var gateReport *redteam.Report
			if strings.TrimSpace(gatePath) != "" {
				data, err := os.ReadFile(gatePath)
				if err != nil {
					return err
				}
				var r redteam.Report
				if err := json.Unmarshal(data, &r); err != nil {
					return fmt.Errorf("invalid gate report JSON: %w", err)
				}
				gateReport = &r
			}
			updated, err := ledger.VerifyFinding(args[0], status, notes, gateReport)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(updated)
		},
	}
	cmd.Flags().StringVar(&status, "status", redteam.StatusVerified, "Verification status: verified, false_positive, unverified, or mitigated")
	cmd.Flags().StringVar(&notes, "notes", "", "Verifier notes (redacted before storage)")
	cmd.Flags().StringVar(&gatePath, "gate", "", "Optional redteam gate JSON report path for score extraction")
	return cmd
}

func newRedTeamLedgerExportCommand() *cobra.Command {
	var engagement, status, format string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export ledger findings as Markdown, SARIF v2.1.0, or JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			ledger, err := openRedTeamLedgerCLI()
			if err != nil {
				return err
			}
			defer ledger.Close()
			findings, err := ledger.Query(redteam.LedgerQuery{
				Workspace:  cliWorkspaceRoot(),
				Engagement: engagement,
				Status:     status,
				Limit:      500,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "md", "markdown":
				_, err = io.WriteString(out, redteam.ExportMarkdown(findings, engagement))
				return err
			case "sarif":
				data, err := redteam.ExportSARIF(findings)
				if err != nil {
					return err
				}
				_, err = out.Write(data)
				return err
			case "", "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(findings)
			default:
				return fmt.Errorf("unknown format %q (expected json, md, or sarif)", format)
			}
		},
	}
	cmd.Flags().StringVar(&engagement, "engagement", "", "Filter by engagement name")
	cmd.Flags().StringVar(&status, "status", "", "Filter by verification status")
	cmd.Flags().StringVar(&format, "format", "md", "Export format: json, md, or sarif")
	return cmd
}

func redTeamFormat(cmd *cobra.Command) string {
	format, err := cmd.Flags().GetString("format")
	if err != nil {
		return "json"
	}
	return format
}

func writeRedTeamReport(out io.Writer, report redteam.Report, format string) error {
	data, err := redteam.FormatReport(report, format)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		return errors.New("could not write red-team report")
	}
	if report.Verdict == "incomplete" {
		return errors.New("red-team analysis incomplete; see report")
	}
	return nil
}

func writeRedTeamCodeScan(out io.Writer, report redteam.CodeScanReport, format string) error {
	data, err := redteam.FormatCodeScan(report, format)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		return errors.New("could not write source prefilter report")
	}
	if report.Verdict == "incomplete" {
		return errors.New("source prefilter incomplete; see report")
	}
	return nil
}
