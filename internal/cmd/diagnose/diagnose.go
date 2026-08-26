package diagnose

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/maxim/netdoctor/internal/collectors"
	"github.com/maxim/netdoctor/internal/netdoctor"
	"github.com/spf13/cobra"
)

type CommandOptions struct {
	JSON                    bool
	Verbose                 bool
	Expert                  bool
	Interface               string
	ProbeManifest           string
	PcapOut                 string
	SocketMark              string
	WireGuardPrivateKeyFile string
	Timeout                 time.Duration
}

type DiagnoseService struct {
	Collector netdoctor.Collector
	Analyzer  netdoctor.Analyzer
	Engine    netdoctor.Engine
	Reporter  netdoctor.Reporter
	Logger    *slog.Logger
}

func NewDiagnoseService(c netdoctor.Collector, a netdoctor.Analyzer, e netdoctor.Engine, r netdoctor.Reporter, l *slog.Logger) *DiagnoseService {
	return &DiagnoseService{
		Collector: c,
		Analyzer:  a,
		Engine:    e,
		Reporter:  r,
		Logger:    l,
	}
}

func (s *DiagnoseService) Execute(ctx context.Context, opts CommandOptions) error {
	s.Logger.Info("Starting network diagnosis", "verbose", opts.Verbose, "timeout", opts.Timeout, "expert", opts.Expert, "interface", opts.Interface)

	if opts.Interface != "" {
		ctx = context.WithValue(ctx, collectors.ContextKeyInterface, opts.Interface)
	}
	if opts.PcapOut != "" {
		ctx = context.WithValue(ctx, collectors.ContextKeyPcapOut, opts.PcapOut)
	}
	if opts.SocketMark != "" {
		ctx = context.WithValue(ctx, collectors.ContextKeySocketMark, opts.SocketMark)
	}

	if opts.ProbeManifest != "" {
		if collector, ok := s.Collector.(*collectors.LinuxCollector); ok {
			if err := collector.SetProbeManifest(opts.ProbeManifest); err != nil {
				return fmt.Errorf("probe manifest: %w", err)
			}
		}
	}
	if opts.WireGuardPrivateKeyFile != "" {
		if collector, ok := s.Collector.(*collectors.LinuxCollector); ok {
			if err := collector.SetWireGuardPrivateKeyFile(opts.WireGuardPrivateKeyFile); err != nil {
				return fmt.Errorf("wireguard private key: %w", err)
			}
		}
	}

	// 1. Collect
	s.Logger.Debug("Step 1: Collecting network state")
	state, err := s.Collector.Collect(ctx)
	if err != nil {
		s.Logger.Error("Collection failed", "error", err)
		return fmt.Errorf("collection failed: %w", err)
	}

	if opts.Expert {
		if state.Metadata == nil {
			state.Metadata = make(map[string]string)
		}
		state.Metadata["expert_mode"] = "true"
	}

	// 2. Analyze
	s.Logger.Debug("Step 2: Analyzing state")
	results := s.Analyzer.Analyze(ctx, state)

	// 3. Engine (Root Cause Identification)
	s.Logger.Debug("Step 3: Identification of root causes")
	diagnosis := s.Engine.Diagnose(ctx, results)

	// 4. Report
	s.Logger.Debug("Step 4: Generating report")
	if err := s.Reporter.Report(ctx, state, results, diagnosis, opts.JSON, opts.Verbose); err != nil {
		s.Logger.Error("Reporting failed", "error", err)
		return fmt.Errorf("reporting failed: %w", err)
	}

	s.Logger.Info("Diagnosis completed successfully")
	return nil
}

func NewDiagnoseCmd(service *DiagnoseService) *cobra.Command {
	opts := CommandOptions{}
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Run end-to-end network diagnostics",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), opts.Timeout)
			defer cancel()
			return service.Execute(ctx, opts)
		},
	}
	cmd.Flags().BoolVar(&opts.JSON, "json", false, "Output results in JSON format")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "Enable verbose logging and detailed output")
	cmd.Flags().BoolVar(&opts.Expert, "expert", false, "Enable expert mode with advanced forensics")
	cmd.Flags().StringVarP(&opts.Interface, "interface", "i", "", "Network interface to bind for diagnostics (e.g. eth0, wlo1, tun0)")
	cmd.Flags().StringVar(&opts.ProbeManifest, "probe-manifest", "", "JSON file defining control/suspected probe targets and SNI groups")
	cmd.Flags().StringVar(&opts.PcapOut, "pcap-out", "", "Capture active diagnostic traffic with native Linux AF_PACKET to this PCAP file (requires --interface and CAP_NET_RAW/root)")
	cmd.Flags().StringVar(&opts.SocketMark, "socket-mark", "", "Explicit SO_MARK value (e.g. 0x2023); never auto-discovered/applied because mark semantics are host-specific")
	cmd.Flags().StringVar(&opts.WireGuardPrivateKeyFile, "wireguard-private-key-file", "", "Path to a standard base64 WireGuard client private key used only for authenticated diagnostic controls")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 30*time.Second, "Max duration for the diagnostic process")
	return cmd
}
