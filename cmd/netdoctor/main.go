package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/maxim/netdoctor/internal/analyzers"
	comparecmd "github.com/maxim/netdoctor/internal/cmd/compare"
	"github.com/maxim/netdoctor/internal/cmd/diagnose"
	pcapcmd "github.com/maxim/netdoctor/internal/cmd/pcap"
	selftestcmd "github.com/maxim/netdoctor/internal/cmd/selftest"
	"github.com/maxim/netdoctor/internal/collectors"
	"github.com/maxim/netdoctor/internal/engines"
	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/internal/reporters"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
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

	// Dependency Injection: Step 3 - Commands
	service := diagnose.NewDiagnoseService(collector, analyzer, engine, reporter, logger)

	var language string
	rootCmd := &cobra.Command{
		Use:   "netdoctor",
		Short: "Netdoctor is a conservative Linux network measurement and diagnostic utility",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			lang, err := i18n.Parse(language)
			if err != nil {
				return err
			}
			cmd.SetContext(i18n.WithLanguage(cmd.Context(), lang))
			return nil
		},
	}
	rootCmd.PersistentFlags().StringVar(&language, "lang", "en", "Output language / Язык вывода: en or ru")
	rootCmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		lang, err := i18n.Parse(language)
		if err != nil {
			lang = i18n.English
		}
		renderLocalizedHelp(cmd, lang)
	})

	// Add version command
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the version number of netdoctor",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf(i18n.T(cmd.Context(), "netdoctor %s (commit: %s, built at: %s)\n", "netdoctor %s (коммит: %s, собрано: %s)\n"), version, commit, buildTime)
		},
	})

	// Add subcommands
	rootCmd.AddCommand(diagnose.NewDiagnoseCmd(service))
	rootCmd.AddCommand(comparecmd.NewCommand())
	rootCmd.AddCommand(pcapcmd.NewCommand())
	rootCmd.AddCommand(selftestcmd.NewCommand())

	// Setup Global Context with Graceful Shutdown
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Execute
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, i18n.T(rootCmd.Context(), "Fatal error occurred: %v\n", "Критическая ошибка: %v\n"), err)
		os.Exit(1)
	}
}

func renderLocalizedHelp(cmd *cobra.Command, lang i18n.Language) {
	ctx := i18n.WithLanguage(context.Background(), lang)
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, localizeCommandShort(ctx, cmd))
	fmt.Fprintln(out)
	fmt.Fprintln(out, i18n.T(ctx, "Usage:", "Использование:"))
	fmt.Fprintf(out, "  %s\n", cmd.UseLine())

	commands := cmd.Commands()
	visible := make([]*cobra.Command, 0, len(commands))
	for _, sub := range commands {
		if sub.IsAvailableCommand() && !sub.Hidden {
			visible = append(visible, sub)
		}
	}
	if len(visible) > 0 {
		fmt.Fprintln(out)
		fmt.Fprintln(out, i18n.T(ctx, "Available Commands:", "Доступные команды:"))
		for _, sub := range visible {
			fmt.Fprintf(out, "  %-12s %s\n", sub.Name(), localizeCommandShort(ctx, sub))
		}
	}

	flags := cmd.NonInheritedFlags()
	if flags.HasAvailableFlags() {
		fmt.Fprintln(out)
		fmt.Fprintln(out, i18n.T(ctx, "Flags:", "Флаги:"))
		flags.VisitAll(func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			prefix := "      --" + f.Name
			if f.Shorthand != "" {
				prefix = "  -" + f.Shorthand + ", --" + f.Name
			}
			value := ""
			if f.NoOptDefVal == "" {
				value = " " + f.Value.Type()
			}
			fmt.Fprintf(out, "%-28s %s\n", prefix+value, localizeFlagUsage(ctx, f.Name, f.Usage))
		})
	}
	inherited := cmd.InheritedFlags()
	if inherited.HasAvailableFlags() {
		fmt.Fprintln(out)
		fmt.Fprintln(out, i18n.T(ctx, "Global Flags:", "Глобальные флаги:"))
		inherited.VisitAll(func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			prefix := "      --" + f.Name
			if f.Shorthand != "" {
				prefix = "  -" + f.Shorthand + ", --" + f.Name
			}
			value := ""
			if f.NoOptDefVal == "" {
				value = " " + f.Value.Type()
			}
			fmt.Fprintf(out, "%-28s %s\n", prefix+value, localizeFlagUsage(ctx, f.Name, f.Usage))
		})
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(out)
		fmt.Fprintln(out, i18n.Tf(ctx, "Use %q for more information about a command.", "Используйте %q для дополнительной информации о команде.", cmd.CommandPath()+" COMMAND --help"))
	}
}

func localizeCommandShort(ctx context.Context, cmd *cobra.Command) string {
	if !i18n.IsRussian(ctx) {
		return cmd.Short
	}
	switch cmd.Name() {
	case "netdoctor":
		return "Netdoctor — консервативный инструмент измерения и диагностики сети Linux"
	case "diagnose":
		return "Запустить полную диагностику сети"
	case "selftest":
		return "Проверить предварительные условия измерения без запуска выводов о цензуре"
	case "compare":
		return "Семантически сравнить два JSON-результата диагностики netdoctor"
	case "pcap":
		return "Проанализировать packet evidence в classic PCAP без атрибуции источника reset"
	case "version":
		return "Показать версию netdoctor"
	case "completion":
		return "Создать скрипт автодополнения для выбранной оболочки"
	case "bash":
		return "Создать скрипт автодополнения для Bash"
	case "zsh":
		return "Создать скрипт автодополнения для Zsh"
	case "fish":
		return "Создать скрипт автодополнения для Fish"
	case "powershell":
		return "Создать скрипт автодополнения для PowerShell"
	default:
		return cmd.Short
	}
}

func localizeFlagUsage(ctx context.Context, name, fallback string) string {
	if !i18n.IsRussian(ctx) {
		return fallback
	}
	switch name {
	case "lang":
		return "Язык вывода: en или ru"
	case "json":
		return "Вывести результат в формате JSON (машинный контракт остаётся на английском)"
	case "verbose":
		return "Включить подробное логирование и расширенный вывод"
	case "expert":
		return "Включить экспертный режим с расширенной форензикой"
	case "interface":
		return "Сетевой интерфейс для привязки диагностики (например eth0, wlo1, tun0)"
	case "probe-manifest":
		return "JSON-файл с контрольными/подозреваемыми целями проб и SNI-группами"
	case "pcap-out":
		return "Сохранить активный диагностический трафик в PCAP через Linux AF_PACKET"
	case "socket-mark":
		return "Явное значение SO_MARK; никогда не определяется и не применяется автоматически"
	case "wireguard-private-key-file":
		return "Путь к base64 приватному ключу WireGuard, используемому только диагностическими контролями"
	case "timeout":
		return "Максимальная длительность выполнения"
	case "changed-only":
		return "Показывать только изменившиеся поля"
	case "diagnosis":
		return "Файл diagnose --json с runtime metadata для консервативного сопоставления packet/probe"
	case "help":
		return "Показать справку"
	default:
		return fallback
	}
}
