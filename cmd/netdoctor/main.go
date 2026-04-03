package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/maxim/netdoctor/internal/analyzers"
	"github.com/maxim/netdoctor/internal/cmd/diagnose"
	"github.com/maxim/netdoctor/internal/collectors"
	"github.com/maxim/netdoctor/internal/engines"
	"github.com/maxim/netdoctor/internal/executors"
	"github.com/maxim/netdoctor/internal/reporters"
	"github.com/spf13/cobra"
)

var (
	version   = "dev"
	commit    = "none"
	buildTime = "unknown"
)

func main() {
	// Initialize slog logger
	// By default, it's LevelInfo. Use -v/--verbose to see more (handled in diagnose service)
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	// Dependency Injection: Step 1 - Collectors (Platform specific)
	collector := collectors.NewLinuxCollector()

	// Dependency Injection: Step 2 - Logic (Domain services)
	analyzer := analyzers.NewDiagnosticAnalyzer()
	engine := engines.NewDiagnosticEngine()
	reporter := reporters.NewCLIReporter()

	// Initializing with dry-run false by default, but it's overridden by CLI flag
	executor := executors.NewLinuxExecutor(logger, true)

	// Dependency Injection: Step 3 - Commands
	service := diagnose.NewDiagnoseService(collector, analyzer, engine, reporter, executor, logger)

	rootCmd := &cobra.Command{
		Use:   "netdoctor",
		Short: "Netdoctor is a production-ready network diagnostic utility",
	}

	// Add version command
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the version number of netdoctor",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("netdoctor %s (commit: %s, built at: %s)\n", version, commit, buildTime)
		},
	})

	// Add subcommands
	rootCmd.AddCommand(diagnose.NewDiagnoseCmd(service))

	// Setup Global Context with Graceful Shutdown
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Execute
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Fatal error occurred: %v\n", err)
		os.Exit(1)
	}
}
