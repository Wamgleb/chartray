package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Wamgleb/chartray/pkg/analyze"
)

func newRulesCmd() *cobra.Command {
	var (
		ruleFiles []string
		output    string
	)
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List the rules chartray checks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			an, err := analyze.New(analyze.Options{RuleFiles: ruleFiles})
			if err != nil {
				return err
			}
			rules := an.Rules()
			sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
			out := cmd.OutOrStdout()
			switch strings.ToLower(output) {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(rules)
			case "table":
				tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tCATEGORY\tMAX SEVERITY\tTITLE")
				for _, r := range rules {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Category, r.Severity, r.Title)
				}
				return tw.Flush()
			default:
				return fmt.Errorf("unknown output format %q (want table or json)", output)
			}
		},
	}
	cmd.Flags().StringArrayVar(&ruleFiles, "rules", nil, "extra CEL rule file (YAML), can be repeated")
	cmd.Flags().StringVarP(&output, "output", "o", "table", "output format: table or json")
	return cmd
}
