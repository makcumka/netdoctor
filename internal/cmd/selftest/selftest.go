package selftest

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/maxim/netdoctor/internal/collectors"
	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	opts := collectors.SelfTestOptions{}
	var asJSON bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:          "selftest",
		Short:        "Validate netdoctor measurement prerequisites without making censorship inferences",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var cancel context.CancelFunc
			if timeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
			report := collectors.RunSelfTest(ctx, opts)
			if asJSON {
				data, err := json.MarshalIndent(report, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
				if !report.Ready {
					return fmt.Errorf("measurement selftest failed")
				}
				return nil
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "NETDOCTOR MEASUREMENT SELFTEST")
			for _, check := range report.Checks {
				fmt.Fprintf(out, "[%s] %-20s %s\n", check.Status, check.Name+":", check.Message)
			}
			if report.Ready {
				fmt.Fprintln(out, "\nREADY: required measurement prerequisites passed. WARN items remain limitations, not failures.")
				return nil
			}
			fmt.Fprintln(out, "\nNOT READY: fix ERROR items before relying on the requested measurement setup.")
			return fmt.Errorf("measurement selftest failed")
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output selftest report as JSON")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "Maximum duration for prerequisite checks")
	cmd.Flags().StringVarP(&opts.Interface, "interface", "i", "", "Interface that diagnose will bind to")
	cmd.Flags().StringVar(&opts.ProbeManifest, "probe-manifest", "", "Probe manifest to validate")
	cmd.Flags().StringVar(&opts.SocketMark, "socket-mark", "", "Explicit SO_MARK value to validate")
	cmd.Flags().StringVar(&opts.WireGuardPrivateKeyFile, "wireguard-private-key-file", "", "WireGuard diagnostic client private-key file to validate")
	return cmd
}
