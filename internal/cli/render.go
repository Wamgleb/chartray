package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newRenderCmd() *cobra.Command {
	var cf chartFlags
	cmd := &cobra.Command{
		Use:   "render CHART",
		Short: "Print the rendered chart, byte for byte like 'helm template'",
		Long: `Print the manifests chartray analyzes. The output is the same as
'helm template' with the same chart, values and flags, which makes it easy to
check that chartray sees exactly what Helm would install.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, res, err := cf.load(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), res.TemplateOutput())
			return err
		},
	}
	cf.add(cmd.Flags())
	return cmd
}
