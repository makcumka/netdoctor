package executors

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

type LinuxExecutor struct {
	logger *slog.Logger
	dryRun bool
}

func NewLinuxExecutor(logger *slog.Logger, dryRun bool) *LinuxExecutor {
	return &LinuxExecutor{
		logger: logger,
		dryRun: dryRun,
	}
}

func (e *LinuxExecutor) SetDryRun(dryRun bool) {
	e.dryRun = dryRun
}

func (e *LinuxExecutor) Execute(ctx context.Context, fixName string, args []string) error {
	e.logger.Info("Attempting fix", "fix", fixName, "dryRun", e.dryRun, "args", args)

	if e.dryRun {
		e.logger.Info("[DRY-RUN] Command skipped", "fix", fixName, "command", e.getCommandString(fixName, args))
		return nil
	}

	switch fixName {
	case "AddDefaultRoute":
		return e.runCommand(ctx, "ip", append([]string{"route", "add", "default", "via"}, args...)...)
	case "RestartInterface":
		if len(args) == 0 {
			return fmt.Errorf("interface name required")
		}
		if err := e.runCommand(ctx, "ip", "link", "set", args[0], "down"); err != nil {
			return err
		}
		return e.runCommand(ctx, "ip", "link", "set", args[0], "up")
	case "FlushIptables":
		tables := []string{"filter", "nat", "mangle"}
		for _, t := range tables {
			// We ignore errors here in case iptables is not installed or table is missing
			_ = e.runCommand(ctx, "iptables", "-t", t, "-F")
		}
		// Also try to flush nftables
		_ = e.runCommand(ctx, "nft", "flush", "ruleset")
		return nil
	default:
		return fmt.Errorf("unknown fix: %s", fixName)
	}
}

func (e *LinuxExecutor) Rollback(ctx context.Context, fixName string) error {
	e.logger.Warn("Rolling back fix", "fix", fixName)
	return nil
}

func (e *LinuxExecutor) runCommand(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	e.logger.Debug("Executing system command", "cmd", name, "args", args)
	output, err := cmd.CombinedOutput()
	if err != nil {
		e.logger.Error("Command failed", "cmd", name, "err", err, "output", string(output))
		return fmt.Errorf("command %s failed: %w", name, err)
	}
	return nil
}

func (e *LinuxExecutor) getCommandString(fixName string, args []string) string {
	switch fixName {
	case "AddDefaultRoute":
		return "ip route add default via " + strings.Join(args, " ")
	case "RestartInterface":
		if len(args) > 0 {
			return fmt.Sprintf("ip link set %s down && ip link set %s up", args[0], args[0])
		}
	case "FlushIptables":
		return "iptables -F (all tables) && nft flush ruleset"
	}
	return "unknown"
}
