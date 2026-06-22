package diagnose

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/maxim/netdoctor/internal/executors"
	"github.com/maxim/netdoctor/internal/netdoctor"
	"github.com/spf13/cobra"
)

type CommandOptions struct {
	JSON    bool
	Verbose bool
	Fix     bool
	DryRun  bool
	Expert  bool
	Timeout time.Duration
}

type DiagnoseService struct {
	Collector netdoctor.Collector
	Analyzer  netdoctor.Analyzer
	Engine    netdoctor.Engine
	Reporter  netdoctor.Reporter
	Executor  netdoctor.Executor
	Logger    *slog.Logger
}

func (s *DiagnoseService) SetExecutorDryRun(dryRun bool) {
	if ex, ok := s.Executor.(*executors.LinuxExecutor); ok {
		ex.SetDryRun(dryRun)
	}
}

func NewDiagnoseService(c netdoctor.Collector, a netdoctor.Analyzer, e netdoctor.Engine, r netdoctor.Reporter, ex netdoctor.Executor, l *slog.Logger) *DiagnoseService {
	return &DiagnoseService{
		Collector: c,
		Analyzer:  a,
		Engine:    e,
		Reporter:  r,
		Executor:  ex,
		Logger:    l,
	}
}

func (s *DiagnoseService) Execute(ctx context.Context, opts CommandOptions) error {
	s.Logger.Info("Starting network diagnosis", "verbose", opts.Verbose, "timeout", opts.Timeout, "expert", opts.Expert)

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

	// 5. Fix (if requested)
	primary := diagnosis.PrimaryCause
	if opts.Fix && primary.FixAction != "" {
		s.Logger.Info("Applying fix", "action", primary.FixAction, "dryRun", opts.DryRun)
		fmt.Printf("\n[FIX] Identified action: %s\n", primary.FixAction)
		if !opts.DryRun {
			fmt.Print("Do you want to apply this fix? [y/N]: ")
			var confirm string
			fmt.Scanln(&confirm)
			if confirm != "y" && confirm != "Y" {
				s.Logger.Info("Fix cancelled by user")
				return nil
			}

			if err := s.Executor.Execute(ctx, primary.FixAction, primary.FixArgs); err != nil {
				s.Logger.Error("Fix execution failed", "error", err)
				return fmt.Errorf("fix failed: %w", err)
			}
			fmt.Println("[OK] Fix applied successfully.")
		} else {
			fmt.Println("[DRY-RUN] No changes were made.")
		}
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
			service.SetExecutorDryRun(opts.DryRun)
			return service.Execute(ctx, opts)
		},
	}
	cmd.Flags().BoolVar(&opts.JSON, "json", false, "Output results in JSON format")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "Enable verbose logging and detailed output")
	cmd.Flags().BoolVarP(&opts.Fix, "fix", "f", false, "Attempt to fix identified network issues")
	cmd.Flags().BoolVarP(&opts.DryRun, "dry-run", "d", true, "Show what would be fixed without applying changes")
	cmd.Flags().BoolVar(&opts.Expert, "expert", false, "Enable expert mode with advanced forensics")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 30*time.Second, "Max duration for the diagnostic process")
	return cmd
}
