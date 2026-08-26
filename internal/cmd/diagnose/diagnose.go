package diagnose

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/maxim/netdoctor/internal/collectors"
	"github.com/maxim/netdoctor/internal/i18n"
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
	runCtx := ctx
	if opts.JSON {
		// JSON is a stable machine interface: keys, enums, and narrative fields stay canonical English
		// regardless of the requested CLI language.
		runCtx = i18n.WithLanguage(runCtx, i18n.English)
	}
	s.Logger.Info(i18n.T(runCtx, "Starting network diagnosis", "Запуск диагностики сети"), "verbose", opts.Verbose, "timeout", opts.Timeout, "expert", opts.Expert, "interface", opts.Interface)

	if opts.Interface != "" {
		runCtx = context.WithValue(runCtx, collectors.ContextKeyInterface, opts.Interface)
	}
	if opts.PcapOut != "" {
		runCtx = context.WithValue(runCtx, collectors.ContextKeyPcapOut, opts.PcapOut)
	}
	if opts.SocketMark != "" {
		runCtx = context.WithValue(runCtx, collectors.ContextKeySocketMark, opts.SocketMark)
	}

	if opts.ProbeManifest != "" {
		if collector, ok := s.Collector.(*collectors.LinuxCollector); ok {
			if err := collector.SetProbeManifest(opts.ProbeManifest); err != nil {
				return fmt.Errorf(i18n.T(ctx, "probe manifest: %w", "манифест проб: %w"), err)
			}
		}
	}
	if opts.WireGuardPrivateKeyFile != "" {
		if collector, ok := s.Collector.(*collectors.LinuxCollector); ok {
			if err := collector.SetWireGuardPrivateKeyFile(opts.WireGuardPrivateKeyFile); err != nil {
				return fmt.Errorf(i18n.T(ctx, "wireguard private key: %w", "приватный ключ WireGuard: %w"), err)
			}
		}
	}

	// 1. Collect
	s.Logger.Debug(i18n.T(runCtx, "Step 1: Collecting network state", "Шаг 1: сбор состояния сети"))
	state, err := s.Collector.Collect(runCtx)
	if err != nil {
		s.Logger.Error(i18n.T(runCtx, "Collection failed", "Сбор данных завершился ошибкой"), "error", err)
		return fmt.Errorf(i18n.T(ctx, "collection failed: %w", "ошибка сбора данных: %w"), err)
	}

	if opts.Expert {
		if state.Metadata == nil {
			state.Metadata = make(map[string]string)
		}
		state.Metadata["expert_mode"] = "true"
	}

	// 2. Analyze
	s.Logger.Debug(i18n.T(runCtx, "Step 2: Analyzing state", "Шаг 2: анализ состояния"))
	results := s.Analyzer.Analyze(runCtx, state)

	// 3. Engine (Root Cause Identification)
	s.Logger.Debug(i18n.T(runCtx, "Step 3: Identification of root causes", "Шаг 3: определение первопричин"))
	diagnosis := s.Engine.Diagnose(runCtx, results)

	// 4. Report
	s.Logger.Debug(i18n.T(runCtx, "Step 4: Generating report", "Шаг 4: формирование отчёта"))
	if err := s.Reporter.Report(runCtx, state, results, diagnosis, opts.JSON, opts.Verbose); err != nil {
		s.Logger.Error(i18n.T(runCtx, "Reporting failed", "Формирование отчёта завершилось ошибкой"), "error", err)
		return fmt.Errorf(i18n.T(ctx, "reporting failed: %w", "ошибка формирования отчёта: %w"), err)
	}

	s.Logger.Info(i18n.T(runCtx, "Diagnosis completed successfully", "Диагностика успешно завершена"))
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
