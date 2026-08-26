package executors

import (
	"context"
	"fmt"
	"log/slog"
)

// LinuxExecutor is retained only as a source-compatibility shim for older code
// that constructed an executor directly. Netdoctor v0.2 exposes no automatic
// network mutation actions; every Execute/Rollback request is rejected.
type LinuxExecutor struct {
	logger *slog.Logger
}

func NewLinuxExecutor(logger *slog.Logger, _ bool) *LinuxExecutor {
	return &LinuxExecutor{logger: logger}
}

// SetDryRun is a no-op compatibility method. There are no executable fixes.
func (e *LinuxExecutor) SetDryRun(_ bool) {}

func (e *LinuxExecutor) Execute(_ context.Context, fixName string, args []string) error {
	if e.logger != nil {
		e.logger.Warn("Rejected automatic network mutation", "fix", fixName, "args", args)
	}
	return fmt.Errorf("automatic network mutations are disabled in netdoctor v0.2: %s", fixName)
}

func (e *LinuxExecutor) Rollback(_ context.Context, fixName string) error {
	return fmt.Errorf("automatic network mutations are disabled in netdoctor v0.2; nothing to roll back: %s", fixName)
}
