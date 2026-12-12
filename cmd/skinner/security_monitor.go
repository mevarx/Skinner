package main

import (
	"github.com/mevarx/Skinner/internal/redteam"
	"github.com/spf13/cobra"
)

func newSecurityMonitorCommand() *cobra.Command {
	var same, total int
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Check headless JSONL from stdin for repeated or excessive tool calls",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			review := redteam.ReviewOpsec(cmd.InOrStdin(), same, total)
			report := securityReport{Check: "monitor", Verdict: "pass", Reviewed: review.Reviewed, Gaps: review.Gaps, Findings: []securityFinding{}}
			// Share event parsing and counting, but expose only the two documented checks.
			for _, f := range review.Findings {
				finding := securityFinding{Line: f.Line}
				switch f.Rule {
				case "opsec-same-tool-loop":
					finding.Rule = "same-tool-loop"
					finding.Remediation = "Check whether the repeated tool calls are making progress."
				case "opsec-total-tool-volume":
					finding.Rule = "total-tool-volume"
					finding.Remediation = "Review the turn for unnecessary tool calls."
				default:
					continue
				}
				report.Findings = append(report.Findings, finding)
			}
			return writeSecurityReport(cmd.OutOrStdout(), report)
		},
	}
	cmd.Flags().IntVar(&same, "same-tool-limit", redteam.DefaultSameToolLimit, "Flag this many consecutive results from one tool")
	cmd.Flags().IntVar(&total, "total-tool-limit", redteam.DefaultTotalToolLimit, "Flag this many total tool results")
	return cmd
}
