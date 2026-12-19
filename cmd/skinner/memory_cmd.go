package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mevarx/Skinner/internal/config"
	"github.com/mevarx/Skinner/internal/memory"
	"github.com/mevarx/Skinner/internal/safetext"
)

func newMemoryCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "memory",
		Short: "Inspect, search, manage, and export Skinner persistent memories",
	}
	cmd.AddCommand(
		newMemoryListCommand(),
		newMemorySearchCommand(),
		newMemoryAddCommand(),
		newMemoryForgetCommand(),
		newMemoryPruneCommand(),
		newMemoryStatsCommand(),
		newMemoryExportCommand(),
	)
	return cmd
}

func openMemoryStoreCLI() (*memory.Store, error) {
	if err := config.EnsureDirs(); err != nil {
		return nil, err
	}
	return memory.NewStore(config.MemoryDBPath())
}

func cliWorkspaceRoot() string {
	if strings.TrimSpace(flagWorkdir) != "" {
		return flagWorkdir
	}
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

func newMemoryListCommand() *cobra.Command {
	var scope string
	var includeArchived bool
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List persistent memories for the current workspace and global scope",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			records, err := store.List(cliWorkspaceRoot(), scope, includeArchived, limit)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(records) == 0 {
				fmt.Fprintln(out, "No memories found.")
				return nil
			}
			for _, r := range records {
				archived := ""
				if r.Archived {
					archived = " [archived]"
				}
				fmt.Fprintf(out, "%s [%s|%s|conf=%.2f|uses=%d]%s %s\n",
					safetext.Sanitize(r.ID),
					safetext.Sanitize(r.Scope),
					safetext.Sanitize(r.Kind),
					r.Confidence,
					r.UseCount,
					archived,
					safetext.Sanitize(r.Title),
				)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "all", "Scope filter: all, workspace, or global")
	cmd.Flags().BoolVar(&includeArchived, "all", false, "Include archived memories")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum entries to list")
	return cmd
}

func newMemorySearchCommand() *cobra.Command {
	var scope, kind string
	var limit int
	cmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search persistent memories ranked by relevance, quality, and recency",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			var kinds []string
			if strings.TrimSpace(kind) != "" {
				kinds = []string{strings.TrimSpace(kind)}
			}
			records, err := store.Recall(memory.RecallOptions{
				Workspace: cliWorkspaceRoot(),
				Query:     strings.Join(args, " "),
				Scope:     scope,
				Kinds:     kinds,
				Limit:     limit,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(records) == 0 {
				fmt.Fprintln(out, "No matching memories found.")
				return nil
			}
			for _, r := range records {
				fmt.Fprintf(out, "%s [%s|%s|conf=%.2f] %s: %s\n",
					safetext.Sanitize(r.ID),
					safetext.Sanitize(r.Scope),
					safetext.Sanitize(r.Kind),
					r.Confidence,
					safetext.Sanitize(r.Title),
					safetext.Sanitize(r.Content),
				)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "all", "Scope filter: all, workspace, or global")
	cmd.Flags().StringVar(&kind, "kind", "", "Kind filter: fact, preference, lesson, playbook, or finding")
	cmd.Flags().IntVar(&limit, "limit", 10, "Maximum entries to return")
	return cmd
}

func newMemoryAddCommand() *cobra.Command {
	var scope, kind, title, tags string
	var confidence float64
	cmd := &cobra.Command{
		Use:   "add <content>",
		Short: "Save a redacted persistent memory entry",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			content := strings.Join(args, " ")
			if strings.TrimSpace(title) == "" {
				runes := []rune(strings.TrimSpace(content))
				if len(runes) > 64 {
					runes = runes[:64]
				}
				title = string(runes)
			}
			var tagList []string
			for _, t := range strings.Split(tags, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					tagList = append(tagList, trimmed)
				}
			}
			rec, err := store.Save(memory.SaveInput{
				Scope:      scope,
				Workspace:  cliWorkspaceRoot(),
				Kind:       kind,
				Title:      title,
				Content:    content,
				Tags:       tagList,
				Confidence: confidence,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved %s [%s|%s]: %s\n",
				safetext.Sanitize(rec.ID),
				safetext.Sanitize(rec.Scope),
				safetext.Sanitize(rec.Kind),
				safetext.Sanitize(rec.Title),
			)
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", memory.ScopeWorkspace, "Scope: workspace or global")
	cmd.Flags().StringVar(&kind, "kind", memory.KindFact, "Kind: fact, preference, lesson, playbook, or finding")
	cmd.Flags().StringVar(&title, "title", "", "Short title (defaults to content prefix)")
	cmd.Flags().StringVar(&tags, "tags", "", "Comma-separated tags")
	cmd.Flags().Float64Var(&confidence, "confidence", 0.75, "Initial confidence (0.05-1.0)")
	return cmd
}

func newMemoryForgetCommand() *cobra.Command {
	var hard bool
	cmd := &cobra.Command{
		Use:   "forget <id>",
		Short: "Archive (or permanently delete with --delete) a memory entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			if hard {
				if err := store.Delete(args[0]); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s.\n", safetext.Sanitize(args[0]))
				return nil
			}
			if err := store.Archive(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Archived %s.\n", safetext.Sanitize(args[0]))
			return nil
		},
	}
	cmd.Flags().BoolVar(&hard, "delete", false, "Permanently delete instead of archiving")
	return cmd
}

func newMemoryPruneCommand() *cobra.Command {
	var maxAgeDays int
	var minConfidence float64
	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Archive stale or low-confidence memory entries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			n, err := store.Prune(maxAgeDays, minConfidence)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Pruned %d memory entry/entries.\n", n)
			return nil
		},
	}
	cmd.Flags().IntVar(&maxAgeDays, "max-age-days", 90, "Archive unused entries older than this many days")
	cmd.Flags().Float64Var(&minConfidence, "min-confidence", 0.35, "Confidence threshold for aging unused entries")
	return cmd
}

func newMemoryStatsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "stats",
		Short: "Show persistent memory counts and feedback metrics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			st, err := store.Stats(cliWorkspaceRoot())
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		},
	}
}

func newMemoryExportCommand() *cobra.Command {
	var format, scope string
	var includeArchived bool
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export persistent memories as JSON or Markdown",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			store, err := openMemoryStoreCLI()
			if err != nil {
				return err
			}
			defer store.Close()
			records, err := store.List(cliWorkspaceRoot(), scope, includeArchived, 500)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "", "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(records)
			case "md", "markdown":
				fmt.Fprintln(out, "# Skinner Persistent Memories")
				fmt.Fprintln(out)
				for _, r := range records {
					fmt.Fprintf(out, "- **%s** (`%s`, `%s`, conf `%.2f`): %s\n",
						safetext.Sanitize(r.Title),
						safetext.Sanitize(r.ID),
						safetext.Sanitize(r.Kind),
						r.Confidence,
						safetext.Sanitize(r.Content),
					)
				}
				return nil
			default:
				return fmt.Errorf("unknown format %q (expected json or md)", format)
			}
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "Output format: json or md")
	cmd.Flags().StringVar(&scope, "scope", "all", "Scope filter: all, workspace, or global")
	cmd.Flags().BoolVar(&includeArchived, "all", false, "Include archived memories")
	return cmd
}
