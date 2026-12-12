package main

import (
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

var inventoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func newSecurityInventoryCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "inventory",
		Short: "Compare approved and observed asset IDs from stdin without network access",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			return writeSecurityReport(cmd.OutOrStdout(), reviewInventory(cmd.InOrStdin()))
		},
	}
}

func reviewInventory(in io.Reader) securityReport {
	report := securityReport{Check: "inventory", Verdict: "pass", Findings: []securityFinding{}}
	data, err := io.ReadAll(io.LimitReader(in, maxSecurityEvidence+1))
	if err != nil || len(data) > maxSecurityEvidence {
		report.Gaps = []string{"could not read inventory within the 64 KiB limit"}
		return report
	}
	type entry struct {
		id   string
		line int
	}
	var entries [2][]entry
	ids := [2]map[string]bool{make(map[string]bool), make(map[string]bool)}
	section := -1
	approvedComplete := false
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case line == "[approved]" && section == -1:
			section = 0
		case line == "[observed]" && section == 0:
			approvedComplete = len(report.Gaps) == 0
			section = 1
		case section < 0 || !inventoryID.MatchString(line):
			report.Gaps = append(report.Gaps, "invalid inventory entry at line "+strconv.Itoa(i+1))
		case ids[section][line]:
			report.Gaps = append(report.Gaps, "duplicate inventory entry at line "+strconv.Itoa(i+1))
		default:
			ids[section][line] = true
			entries[section] = append(entries[section], entry{line, i + 1})
		}
	}
	if section != 1 {
		report.Gaps = append(report.Gaps, "expected [approved] followed by [observed]")
		return report
	}
	for _, item := range entries[0] {
		if !ids[1][item.id] && len(report.Gaps) == 0 {
			report.Findings = append(report.Findings, securityFinding{"missing-asset", item.line, "Confirm that this asset still belongs in the approved inventory and that the observed export covers it."})
		}
	}
	for _, item := range entries[1] {
		if approvedComplete && !ids[0][item.id] {
			report.Findings = append(report.Findings, securityFinding{"unapproved-asset", item.line, "Check this observation against the approved inventory and update the baseline only after review."})
		}
	}
	report.Reviewed = len(entries[0]) + len(entries[1])
	return report
}
